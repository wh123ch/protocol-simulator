<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const registrations = ref([])
const dialogs = ref([])
const messages = ref([])
const stats = reactive({ registrations: 0, activeDialogs: 0, requests: 0, messages: 0, authChallenges: 0 })
const config = reactive({ host: '0.0.0.0', port: 5060, transport: 'both', enableTls: false, tlsPort: 5061, enableRtp: false, domain: 'protosim.local', realm: 'protosim.local', requireAuth: true, proxyAuth: false, answerMode: '200', ringingDelayMs: 80, sdpAudioPort: 40000, users: [] })

function buildConfigPayload() {
  return { ...config, port: Number(config.port), ringingDelayMs: Number(config.ringingDelayMs), sdpAudioPort: Number(config.sdpAudioPort), users: config.users.map((u) => ({ ...u })) }
}
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.users = Array.isArray(c.users) ? c.users.map((u) => ({ ...u })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  registrations.value = Array.isArray(s.registrations) ? s.registrations : []
  dialogs.value = Array.isArray(s.dialogs) ? s.dialogs : []
  messages.value = Array.isArray(s.messages) ? s.messages : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 sip-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAnswer(row) {
  try { await invoke('answer_dialog', { callId: row.callId }); ElMessage.success('已接听'); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReject(row) {
  try { await invoke('reject_dialog', { callId: row.callId, code: 486 }); ElMessage.success('已拒接 486'); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}
function addUser() { config.users.push({ userName: '1003', password: 'sip1003', displayName: 'Charlie' }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('sip:regs', (l) => { if (Array.isArray(l)) registrations.value = l }))
  unsubs.push(onEvent('sip:dialogs', (l) => { if (Array.isArray(l)) dialogs.value = l }))
  unsubs.push(onEvent('sip:messages', (l) => { if (Array.isArray(l)) messages.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="注册表 / 会话 / 消息" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">已注册用户</div><div class="stat-val ok">{{ registrations.length }}</div></div>
        <div class="stat-card"><div class="stat-label">活动会话</div><div class="stat-val">{{ stats.activeDialogs }}</div></div>
        <div class="stat-card"><div class="stat-label">总请求 / 401质询</div><div class="stat-val">{{ stats.requests }} / {{ stats.authChallenges }}</div></div>
        <div class="stat-card"><div class="stat-label">短消息</div><div class="stat-val">{{ stats.messages }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">UDP+TCP: {{ listenAddr || `${config.host}:${config.port}` }} | 域: {{ config.domain }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button></div>
      <div class="section-title">注册绑定 ({{ registrations.length }})</div>
      <el-table :data="registrations" border stripe size="small" max-height="140" empty-text="暂无已注册分机">
        <el-table-column prop="user" label="用户" width="100" class-name="mono" />
        <el-table-column prop="contact" label="Contact" min-width="200" class-name="mono" />
        <el-table-column prop="expires" label="Expires" width="80" align="center" />
        <el-table-column prop="remote" label="来源" width="140" class-name="mono" />
      </el-table>
      <div class="section-title" style="margin-top: 8px">呼叫会话 Dialogs ({{ dialogs.length }})</div>
      <el-table :data="dialogs" border stripe size="small" max-height="140" empty-text="暂无呼叫会话">
        <el-table-column prop="callId" label="Call-ID" width="180" class-name="mono" />
        <el-table-column prop="transport" label="传输" width="60" align="center" />
        <el-table-column prop="state" label="状态" width="95" />
        <el-table-column prop="from" label="From" min-width="160" class-name="mono" />
        <el-table-column label="操作" width="110"><template #default="{ row }"><template v-if="row.state==='Ringing'"><el-button size="small" type="success" link @click="onAnswer(row)">接听</el-button><el-button size="small" type="danger" link @click="onReject(row)">拒接</el-button></template></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top: 8px">MESSAGE 短消息 ({{ messages.length }})</div>
      <el-table :data="messages" border stripe size="small" max-height="130" empty-text="暂无 MESSAGE">
        <el-table-column prop="time" label="时间" width="85" class-name="mono" />
        <el-table-column prop="from" label="From" width="180" class-name="mono" />
        <el-table-column prop="body" label="内容" min-width="200" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置与账号" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'sip-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addUser">新增账号</el-button><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="100px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width: 118px"><el-option value="both" label="TCP + UDP" /><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item label="UDP/TCP端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Domain"><el-input v-model="config.domain" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="Realm"><el-input v-model="config.realm" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="应答策略"><el-select v-model="config.answerMode" style="width: 130px"><el-option value="200" label="200 OK 自动接听" /><el-option value="486" label="486 Busy 拒接" /><el-option value="ringing" label="保持 180 振铃" /></el-select></el-form-item>
          <el-form-item label="Digest 鉴权"><el-switch v-model="config.requireAuth" /></el-form-item>
          <el-form-item label="407代理鉴权"><el-switch v-model="config.proxyAuth" /></el-form-item>
          <el-form-item label="SIPS/TLS(5061)"><el-switch v-model="config.enableTls" /></el-form-item>
          <el-form-item label="RTP回显(PCMU)"><el-switch v-model="config.enableRtp" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.users" border stripe size="small" max-height="240">
        <el-table-column label="用户名" width="120"><template #default="{ row }"><el-input v-model="row.userName" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="密码" width="140"><template #default="{ row }"><el-input v-model="row.password" size="small" /></template></el-table-column>
        <el-table-column label="显示名" min-width="140"><template #default="{ row }"><el-input v-model="row.displayName" size="small" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.users.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
