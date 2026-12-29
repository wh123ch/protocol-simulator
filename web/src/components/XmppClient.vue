<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Plus, Delete, Connection } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })

const tab = ref('chat')
const config = reactive({
  host: '127.0.0.1',
  port: 5222,
  transport: 'tcp',
  domain: 'example.com',
  username: 'alice',
  password: 'alice123',
  resource: 'protosim',
  tlsMode: 'auto',
  skipTlsVerify: true,
  saslMechanism: 'auto',
  sendInitialPresence: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  jid: '',
  bareJid: '',
  remoteAddr: '',
  localAddr: '',
  tlsActive: false,
  saslMechanism: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
})

const roster = ref([])
const presences = ref([])
const messages = ref([])
const discoInfo = ref(null)
const lastPingMs = ref(null)

const msgForm = reactive({ to: 'bob@example.com', type: 'chat', subject: '', body: '', thread: '' })
const rosterForm = reactive({ jid: '', name: '', group: 'Friends' })
const presForm = reactive({ type: '', show: '', status: '在线', priority: 0, to: '' })
const targetForm = reactive({ to: 'example.com' })
const rawXML = ref("<iq id='raw-ping-1' to='example.com' type='get'><ping xmlns='urn:xmpp:ping'/></iq>")

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 5222,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.roster)) roster.value = s.roster
  if (Array.isArray(s.presences)) presences.value = s.presences
  if (Array.isArray(s.messages)) messages.value = s.messages
  if (s.discoInfo !== undefined) discoInfo.value = s.discoInfo
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先连接 XMPP 服务端')
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendMsg() {
  if (!ensureConnected()) return
  if (!msgForm.to.trim() || !msgForm.body.trim()) return ElMessage.warning('请填写目标 JID 和消息内容')
  try {
    applySnap(await invoke('send_message', { ...msgForm }), false)
    msgForm.body = ''
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearMessages() {
  try { applySnap(await invoke('clear_messages'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function fetchRoster() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('get_roster'), false)
    ElMessage.success('已拉取名册 (jabber:iq:roster)')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveRosterItem() {
  if (!ensureConnected()) return
  if (!rosterForm.jid.trim()) return ElMessage.warning('请填写联系人 JID')
  try {
    applySnap(await invoke('set_roster_item', { ...rosterForm, remove: false }), false)
    rosterForm.jid = ''
    rosterForm.name = ''
    ElMessage.success('已提交名册更新')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function removeRosterItem(jid) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('set_roster_item', { jid, remove: true }), false)
    ElMessage.success(`已移除 ${jid}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendPresence() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_presence', { ...presForm, priority: Number(presForm.priority) || 0 }), false)
    ElMessage.success('已发送 Presence')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doPing() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('ping', { to: targetForm.to.trim() })
    applySnap(r, false)
    lastPingMs.value = r?.latencyMs ?? null
    ElMessage.success(`Ping 成功: ${(r?.latencyMs ?? 0).toFixed(2)} ms`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doDisco() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('disco_info', { to: targetForm.to.trim() }), false)
    ElMessage.success('已获取 disco#info')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  if (!ensureConnected()) return
  if (!rawXML.value.trim()) return
  try {
    applySnap(await invoke('send_raw_xml', { xml: rawXML.value }), false)
    ElMessage.success('原始 XML 已发送')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('xmpp:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span v-if="status.jid" class="mono" style="font-size: 12px">JID: <strong>{{ status.jid }}</strong></span>
          <el-tag v-if="status.connected" :type="status.tlsActive ? 'success' : 'info'" size="small">{{ status.tlsActive ? 'TLS' : '明文' }}</el-tag>
          <el-tag v-if="status.connected && status.saslMechanism" size="small">{{ status.saslMechanism }}</el-tag>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
      </div>

      <el-form inline label-width="76px" style="margin-top: 8px">
        <el-form-item label="服务端"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item label="传输层">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item label="域名"><el-input v-model="config.domain" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item label="用户名"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 102px" /></el-form-item>
        <el-form-item label="密码"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item label="资源"><el-input v-model="config.resource" :disabled="running" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item label="SASL 机制">
          <el-select v-model="config.saslMechanism" :disabled="running" style="width: 132px">
            <el-option value="auto" label="auto (优先SCRAM)" />
            <el-option value="SCRAM-SHA-1" label="SCRAM-SHA-1" />
            <el-option value="PLAIN" label="PLAIN" />
          </el-select>
        </el-form-item>
        <el-form-item label="STARTTLS">
          <el-select v-model="config.tlsMode" :disabled="running" style="width: 118px">
            <el-option value="auto" label="auto (自动)" />
            <el-option value="starttls" label="starttls (强制)" />
            <el-option value="disabled" label="disabled (明文)" />
          </el-select>
        </el-form-item>
        <el-form-item label="跳过校验"><el-checkbox v-model="config.skipTlsVerify" :disabled="running" title="本地自签名证书测试" /></el-form-item>
        <el-form-item label="初始上线"><el-checkbox v-model="config.sendInitialPresence" :disabled="running" /></el-form-item>
        <el-form-item label="自动重连"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item label="重连间隔"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="即时消息" name="chat">
        <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
              <el-input v-model="msgForm.to" placeholder="目标 JID (如 bob@example.com)" class="mono" style="width: 220px" size="small" />
              <el-select v-model="msgForm.type" style="width: 104px" size="small">
                <el-option value="chat" label="chat" />
                <el-option value="normal" label="normal" />
                <el-option value="headline" label="headline" />
              </el-select>
              <el-input v-model="msgForm.subject" placeholder="主题(可选)" style="width: 140px" size="small" />
              <el-input v-model="msgForm.thread" placeholder="Thread(可选)" class="mono" style="width: 120px" size="small" />
              <el-button size="small" :icon="Delete" @click="clearMessages">清空</el-button>
            </div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="msgForm.body" placeholder="输入消息正文后回车发送" @keyup.enter="sendMsg" />
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendMsg">发送消息</el-button>
            </div>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="messages" height="100%" border stripe size="small" empty-text="暂无收发消息">
              <el-table-column prop="time" label="时间" width="78" class-name="mono" />
              <el-table-column label="方向" width="66" align="center">
                <template #default="{ row }"><el-tag :type="row.direction === 'out' ? 'primary' : 'success'" size="small">{{ row.direction === 'out' ? '发出' : '收到' }}</el-tag></template>
              </el-table-column>
              <el-table-column prop="type" label="类型" width="76" align="center" class-name="mono" />
              <el-table-column prop="from" label="From" min-width="150" class-name="mono" />
              <el-table-column prop="to" label="To" min-width="150" class-name="mono" />
              <el-table-column label="正文" min-width="220">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-word">{{ row.body }}</div></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="名册与在线状态" name="roster">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>名册 Roster ({{ roster.length }})</span>
              <div class="toolbar-group">
                <el-input v-model="rosterForm.jid" placeholder="联系人 JID" class="mono" style="width: 170px" size="small" />
                <el-input v-model="rosterForm.name" placeholder="备注名" style="width: 100px" size="small" />
                <el-input v-model="rosterForm.group" placeholder="分组" style="width: 100px" size="small" />
                <el-button size="small" type="primary" :icon="Plus" @click="saveRosterItem">添加/更新</el-button>
                <el-button size="small" :icon="Refresh" @click="fetchRoster">拉取名册</el-button>
              </div>
            </div>
            <el-table :data="roster" border stripe size="small" max-height="170" empty-text="点击「拉取名册」获取 jabber:iq:roster">
              <el-table-column prop="jid" label="JID" min-width="180" class-name="mono" />
              <el-table-column prop="name" label="名称" width="120" />
              <el-table-column prop="subscription" label="订阅" width="90" align="center" class-name="mono" />
              <el-table-column label="分组" min-width="120">
                <template #default="{ row }">{{ (row.groups || []).join(', ') || '-' }}</template>
              </el-table-column>
              <el-table-column label="操作" width="120" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" @click="msgForm.to = row.jid; tab = 'chat'">聊天</el-button>
                  <el-button link type="danger" size="small" @click="removeRosterItem(row.jid)">删</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>发布与查看 Presence</span></div>
            <el-form inline label-width="62px" style="margin-bottom: 8px">
              <el-form-item label="类型">
                <el-select v-model="presForm.type" style="width: 120px" size="small">
                  <el-option value="" label="available (上线)" />
                  <el-option value="unavailable" label="unavailable (离线)" />
                  <el-option value="subscribe" label="subscribe" />
                  <el-option value="subscribed" label="subscribed" />
                </el-select>
              </el-form-item>
              <el-form-item label="Show">
                <el-select v-model="presForm.show" style="width: 96px" size="small" clearable>
                  <el-option value="chat" label="chat" />
                  <el-option value="away" label="away" />
                  <el-option value="dnd" label="dnd" />
                  <el-option value="xa" label="xa" />
                </el-select>
              </el-form-item>
              <el-form-item label="状态"><el-input v-model="presForm.status" size="small" style="width: 130px" /></el-form-item>
              <el-form-item label="优先级"><el-input-number v-model="presForm.priority" :min="-128" :max="127" size="small" style="width: 90px" /></el-form-item>
              <el-form-item label="定向"><el-input v-model="presForm.to" placeholder="可选 JID" class="mono" size="small" style="width: 150px" /></el-form-item>
              <el-button size="small" type="primary" :disabled="!running" @click="sendPresence">发布</el-button>
            </el-form>
            <el-table :data="presences" border stripe size="small" max-height="170" empty-text="暂无联系人在线状态">
              <el-table-column prop="jid" label="JID" min-width="200" class-name="mono" />
              <el-table-column prop="type" label="状态类型" width="110" align="center" class-name="mono" />
              <el-table-column prop="show" label="Show" width="80" align="center" class-name="mono" />
              <el-table-column prop="status" label="状态文本" min-width="140" />
              <el-table-column prop="priority" label="优先级" width="70" align="right" class-name="mono" />
              <el-table-column prop="updatedAt" label="更新时间" width="84" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="Ping / Disco / 原始 XML" name="tools">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>XEP-0199 Ping & XEP-0030 服务发现 (disco#info)</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
              <span class="muted">目标实体</span>
              <el-input v-model="targetForm.to" class="mono" style="width: 220px" size="small" />
              <el-button size="small" type="primary" :icon="Connection" :disabled="!running" @click="doPing">发送 Ping</el-button>
              <el-button size="small" :disabled="!running" @click="doDisco">查询 disco#info</el-button>
              <span v-if="lastPingMs !== null" class="mono" style="font-size: 12px; color: var(--ok)">RTT = {{ lastPingMs.toFixed(2) }} ms</span>
            </div>
            <div v-if="discoInfo" style="font-size: 12px">
              <div class="muted" style="margin-bottom: 4px">来源：<span class="mono">{{ discoInfo.from }}</span></div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap">
                <el-tag v-for="f in (discoInfo.features || [])" :key="f" size="small" class="mono">{{ f }}</el-tag>
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>自定义原始 XML 节（可测试畸形 XML / 扩展节）</span></div>
            <el-input v-model="rawXML" type="textarea" :rows="4" class="mono" placeholder="输入原始 XML 节" />
            <div style="margin-top: 8px">
              <el-button type="primary" size="small" :disabled="!running" @click="sendRaw">发送原始 XML</el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
