<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('mib')
const configPath = ref('')
const listenAddr = ref('')
const oids = ref([])
const stats = reactive({ oidCount: 0, requests: 0, getOps: 0, setOps: 0, trapsSent: 0, authErrors: 0 })
const config = reactive({ host: '0.0.0.0', port: 161, transport: 'both', enableTcp: true, engineIdHex: '', readCommunity: 'public', writeCommunity: 'private', trapTarget: '127.0.0.1:162', users: [], oids: [] })
const trap = reactive({ target: '127.0.0.1:162', trapOid: '1.3.6.1.4.1.99999.0.1', oid: '1.3.6.1.4.1.99999.3.0', value: 'ALARM-TEST', inform: false })

function buildConfigPayload() {
  return { ...config, enableTcp: config.transport !== 'udp', port: Number(config.port), users: config.users.map((u) => ({ ...u })), oids: config.oids.map((o) => ({ ...o })) }
}
defineExpose({ buildConfigPayload })
function applyCfg(c) {
  if (!c) return
  Object.assign(config, c)
  if (!config.transport) config.transport = c.enableTcp ? 'both' : 'udp'
  config.users = Array.isArray(c.users) ? c.users.map((u) => ({ ...u })) : []
  config.oids = Array.isArray(c.oids) ? c.oids.map((o) => ({ ...o })) : []
  trap.target = c.trapTarget || trap.target
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  oids.value = Array.isArray(s.oids) ? s.oids : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onUpdateOID(row) {
  try { oids.value = await invoke('update_oid', { oid: row.oid, value: row.value }); ElMessage.success(`已更新 ${row.oid}`) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSendTrap() {
  try {
    const r = await invoke('send_trap', { ...trap })
    ElMessage.success(trap.inform ? (r.acked ? 'Inform 已收到确认' : 'Inform 未确认') : 'SNMPv2-Trap 已发送')
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 snmp-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
function addOID() { config.oids.push({ oid: '1.3.6.1.4.1.99999.10.0', name: 'customOID', type: 'STRING', value: 'val', writable: true }) }
function addUser() { config.users.push({ userName: 'user2', authProto: 'SHA256', authPass: 'AuthPass1234', privProto: 'AES128', privPass: 'PrivPass1234', writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('snmp:oids', (l) => { if (Array.isArray(l)) oids.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="MIB 树与 Trap 发送" name="mib">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">OID 数</div><div class="stat-val ok">{{ oids.length }}</div></div>
        <div class="stat-card"><div class="stat-label">请求 / Get / Set</div><div class="stat-val">{{ stats.requests }} / {{ stats.getOps }} / {{ stats.setOps }}</div></div>
        <div class="stat-card"><div class="stat-label">已发 Trap</div><div class="stat-val">{{ stats.trapsSent }}</div></div>
        <div class="stat-card"><div class="stat-label">鉴权/解码错</div><div class="stat-val" :class="stats.authErrors ? 'err' : ''">{{ stats.authErrors }}</div></div>
      </div>
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted mono">{{ listenAddr || `${config.host}:${config.port}` }}</span>
          <el-input v-model="trap.target" size="small" style="width: 135px" class="mono" placeholder="Trap目标" />
          <el-input v-model="trap.value" size="small" style="width: 130px" class="mono" placeholder="附带值" />
          <el-checkbox v-model="trap.inform" size="small">Inform</el-checkbox>
          <el-button size="small" type="primary" @click="onSendTrap">发送 Trap/Inform</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <el-table :data="oids" border stripe size="small" height="100%">
        <el-table-column prop="oid" label="OID" width="190" class-name="mono" />
        <el-table-column prop="name" label="名称" width="125" />
        <el-table-column prop="type" label="类型" width="90" align="center" />
        <el-table-column label="当前值" min-width="200"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可写" width="52" align="center"><template #default="{ row }">{{ row.writable ? '✓' : '' }}</template></el-table-column>
        <el-table-column label="操作" width="60"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdateOID(row)">应用</el-button></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置与 USM 用户" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'snmp-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="100px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width: 118px"><el-option value="both" label="TCP + UDP" /><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="只读团体名"><el-input v-model="config.readCommunity" style="width: 110px" class="mono" /></el-form-item>
          <el-form-item label="读写团体名"><el-input v-model="config.writeCommunity" style="width: 110px" class="mono" /></el-form-item>
          <el-form-item label="EngineID"><el-input v-model="config.engineIdHex" style="width: 240px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <div class="toolbar"><span class="section-title">SNMPv3 USM 用户</span><el-button size="small" :icon="Plus" @click="addUser">新增用户</el-button></div>
      <el-table :data="config.users" border stripe size="small" max-height="150">
        <el-table-column label="用户名" width="110"><template #default="{ row }"><el-input v-model="row.userName" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="认证算法 (authProtocol)" width="175"><template #default="{ row }"><el-select v-model="row.authProto" size="small"><el-option value="none" label="无认证 (noAuth)" /><el-option value="MD5" label="HMAC-MD5-96" /><el-option value="SHA1" label="HMAC-SHA-96" /><el-option value="SHA224" label="HMAC-SHA-224-128" /><el-option value="SHA256" label="HMAC-SHA-256-192" /><el-option value="SHA384" label="HMAC-SHA-384-256" /><el-option value="SHA512" label="HMAC-SHA-512-384" /></el-select></template></el-table-column>
        <el-table-column label="认证口令 (authKey)" width="130"><template #default="{ row }"><el-input v-model="row.authPass" size="small" :disabled="row.authProto === 'none'" /></template></el-table-column>
        <el-table-column label="加密协议 (privProtocol)" width="155"><template #default="{ row }"><el-select v-model="row.privProto" size="small" :disabled="row.authProto === 'none'"><el-option value="none" label="无加密 (noPriv)" /><el-option value="DES" label="CBC-DES" /><el-option value="AES128" label="CFB128-AES-128" /><el-option value="AES192" label="CFB128-AES-192" /><el-option value="AES256" label="CFB128-AES-256" /></el-select></template></el-table-column>
        <el-table-column label="加密口令 (privKey)" width="130"><template #default="{ row }"><el-input v-model="row.privPass" size="small" :disabled="row.privProto === 'none'" /></template></el-table-column>
        <el-table-column label="可写" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.users.splice($index, 1)" /></template></el-table-column>
      </el-table>
      <div class="toolbar" style="margin-top: 8px"><span class="section-title">MIB 对象</span><el-button size="small" :icon="Plus" @click="addOID">新增 OID</el-button></div>
      <el-table :data="config.oids" border stripe size="small" max-height="170">
        <el-table-column label="OID" width="190"><template #default="{ row }"><el-input v-model="row.oid" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="名称" width="120"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="类型" width="105"><template #default="{ row }"><el-select v-model="row.type" size="small"><el-option v-for="t in ['STRING','INT','GAUGE32','COUNTER32','COUNTER64','TIMETICKS','IP','OID']" :key="t" :value="t" :label="t" /></el-select></template></el-table-column>
        <el-table-column label="默认值" min-width="140"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可写" width="50" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.oids.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
