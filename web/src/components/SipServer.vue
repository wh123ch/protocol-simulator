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
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 sip-server.json', 'Saved sip-server.json')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAnswer(row) {
  try { await invoke('answer_dialog', { callId: row.callId }); ElMessage.success(tr('已接听', 'Call answered')); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReject(row) {
  try { await invoke('reject_dialog', { callId: row.callId, code: 486 }); ElMessage.success(tr('已拒接 486', 'Rejected (486)')); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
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
    <el-tab-pane :label="tr('注册表 / 会话 / 消息', 'Registrations / Dialogs / Messages')" name="overview">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('已注册用户', 'Registered Users') }}</div><div class="stat-val ok">{{ registrations.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('活动会话', 'Active Dialogs') }}</div><div class="stat-val">{{ stats.activeDialogs }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('总请求 / 401质询', 'Requests / 401 Challenges') }}</div><div class="stat-val">{{ stats.requests }} / {{ stats.authChallenges }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('短消息', 'Messages') }}</div><div class="stat-val">{{ stats.messages }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">UDP+TCP: {{ listenAddr || `${config.host}:${config.port}` }} | {{ tr('域', 'Domain') }}: {{ config.domain }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <div class="section-title">{{ tr(`注册绑定 (${registrations.length})`, `Registrations (${registrations.length})`) }}</div>
      <el-table :data="registrations" border stripe size="small" max-height="140" :empty-text="tr('暂无已注册分机', 'No registered endpoints')">
        <el-table-column prop="user" :label="tr('用户', 'User')" width="100" class-name="mono" />
        <el-table-column prop="contact" label="Contact" min-width="200" class-name="mono" />
        <el-table-column prop="expires" label="Expires" width="80" align="center" />
        <el-table-column prop="remote" :label="tr('来源', 'Remote')" width="140" class-name="mono" />
      </el-table>
      <div class="section-title" style="margin-top: 8px">{{ tr(`呼叫会话 Dialogs (${dialogs.length})`, `Call Dialogs (${dialogs.length})`) }}</div>
      <el-table :data="dialogs" border stripe size="small" max-height="140" :empty-text="tr('暂无呼叫会话', 'No call dialogs')">
        <el-table-column prop="callId" label="Call-ID" width="180" class-name="mono" />
        <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="62" align="center" />
        <el-table-column prop="state" :label="tr('状态', 'State')" width="95" />
        <el-table-column prop="from" label="From" min-width="160" class-name="mono" />
        <el-table-column :label="tr('操作', 'Actions')" width="120"><template #default="{ row }"><template v-if="row.state==='Ringing'"><el-button size="small" type="success" link @click="onAnswer(row)">{{ tr('接听', 'Answer') }}</el-button><el-button size="small" type="danger" link @click="onReject(row)">{{ tr('拒接', 'Reject') }}</el-button></template></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top: 8px">{{ tr(`MESSAGE 短消息 (${messages.length})`, `MESSAGEs (${messages.length})`) }}</div>
      <el-table :data="messages" border stripe size="small" max-height="130" :empty-text="tr('暂无 MESSAGE', 'No MESSAGEs')">
        <el-table-column prop="time" :label="tr('时间', 'Time')" width="85" class-name="mono" />
        <el-table-column prop="from" label="From" width="180" class-name="mono" />
        <el-table-column prop="body" :label="tr('内容', 'Body')" min-width="200" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置与账号', 'Server Config & Accounts')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'sip-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="126px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" style="width: 118px"><el-option value="both" label="TCP + UDP" /><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('UDP/TCP端口', 'UDP/TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Domain"><el-input v-model="config.domain" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="Realm"><el-input v-model="config.realm" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('应答策略', 'Answer Mode')"><el-select v-model="config.answerMode" style="width: 165px"><el-option value="200" :label="tr('200 OK 自动接听', '200 OK Auto-Answer')" /><el-option value="486" :label="tr('486 Busy 拒接', '486 Busy Reject')" /><el-option value="ringing" :label="tr('保持 180 振铃', 'Hold 180 Ringing')" /></el-select></el-form-item>
          <el-form-item :label="tr('Digest 鉴权', 'Digest Auth')"><el-switch v-model="config.requireAuth" /></el-form-item>
          <el-form-item :label="tr('407代理鉴权', '407 Proxy Auth')"><el-switch v-model="config.proxyAuth" /></el-form-item>
          <el-form-item label="SIPS/TLS(5061)"><el-switch v-model="config.enableTls" /></el-form-item>
          <el-form-item :label="tr('RTP回显(PCMU)', 'RTP Echo (PCMU)')"><el-switch v-model="config.enableRtp" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.users" border stripe size="small" max-height="240">
        <el-table-column :label="tr('用户名', 'Username')" width="120"><template #default="{ row }"><el-input v-model="row.userName" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('密码', 'Password')" width="140"><template #default="{ row }"><el-input v-model="row.password" size="small" /></template></el-table-column>
        <el-table-column :label="tr('显示名', 'Display Name')" min-width="140"><template #default="{ row }"><el-input v-model="row.displayName" size="small" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Act')" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.users.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
