<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Plus, Delete, Connection } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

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
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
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
    ElMessage.warning(tr('请先连接 XMPP 服务端', 'Please connect to the XMPP server first'))
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendMsg() {
  if (!ensureConnected()) return
  if (!msgForm.to.trim() || !msgForm.body.trim()) return ElMessage.warning(tr('请填写目标 JID 和消息内容', 'Target JID and message body are required'))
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
    ElMessage.success(tr('已拉取名册 (jabber:iq:roster)', 'Roster fetched (jabber:iq:roster)'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveRosterItem() {
  if (!ensureConnected()) return
  if (!rosterForm.jid.trim()) return ElMessage.warning(tr('请填写联系人 JID', 'Contact JID is required'))
  try {
    applySnap(await invoke('set_roster_item', { ...rosterForm, remove: false }), false)
    rosterForm.jid = ''
    rosterForm.name = ''
    ElMessage.success(tr('已提交名册更新', 'Roster update submitted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function removeRosterItem(jid) {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('set_roster_item', { jid, remove: true }), false)
    ElMessage.success(tr(`已移除 ${jid}`, `Removed ${jid}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendPresence() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('send_presence', { ...presForm, priority: Number(presForm.priority) || 0 }), false)
    ElMessage.success(tr('已发送 Presence', 'Presence sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doPing() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('ping', { to: targetForm.to.trim() })
    applySnap(r, false)
    lastPingMs.value = r?.latencyMs ?? null
    ElMessage.success(tr(`Ping 成功: ${(r?.latencyMs ?? 0).toFixed(2)} ms`, `Ping OK: ${(r?.latencyMs ?? 0).toFixed(2)} ms`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doDisco() {
  if (!ensureConnected()) return
  try {
    applySnap(await invoke('disco_info', { to: targetForm.to.trim() }), false)
    ElMessage.success(tr('已获取 disco#info', 'Fetched disco#info'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  if (!ensureConnected()) return
  if (!rawXML.value.trim()) return
  try {
    applySnap(await invoke('send_raw_xml', { xml: rawXML.value }), false)
    ElMessage.success(tr('原始 XML 已发送', 'Raw XML sent'))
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
          <el-tag v-if="status.connected" :type="status.tlsActive ? 'success' : 'info'" size="small">{{ status.tlsActive ? 'TLS' : tr('明文', 'Plain') }}</el-tag>
          <el-tag v-if="status.connected && status.saslMechanism" size="small">{{ status.saslMechanism }}</el-tag>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('域名', 'Domain')"><el-input v-model="config.domain" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 102px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('资源', 'Resource')"><el-input v-model="config.resource" :disabled="running" class="mono" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('SASL 机制', 'SASL Mech.')">
          <el-select v-model="config.saslMechanism" :disabled="running" style="width: 146px">
            <el-option value="auto" :label="tr('auto (优先SCRAM)', 'auto (prefer SCRAM)')" />
            <el-option value="SCRAM-SHA-1" label="SCRAM-SHA-1" />
            <el-option value="PLAIN" label="PLAIN" />
          </el-select>
        </el-form-item>
        <el-form-item label="STARTTLS">
          <el-select v-model="config.tlsMode" :disabled="running" style="width: 126px">
            <el-option value="auto" :label="tr('auto (自动)', 'auto')" />
            <el-option value="starttls" :label="tr('starttls (强制)', 'starttls (req.)')" />
            <el-option value="disabled" :label="tr('disabled (明文)', 'disabled (plain)')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('跳过校验', 'Skip Verify')"><el-checkbox v-model="config.skipTlsVerify" :disabled="running" :title="tr('本地自签名证书测试', 'For local self-signed cert testing')" /></el-form-item>
        <el-form-item :label="tr('初始上线', 'Init Presence')"><el-checkbox v-model="config.sendInitialPresence" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('即时消息', 'Messages')" name="chat">
        <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
              <el-input v-model="msgForm.to" :placeholder="tr('目标 JID (如 bob@example.com)', 'Target JID (e.g. bob@example.com)')" class="mono" style="width: 230px" size="small" />
              <el-select v-model="msgForm.type" style="width: 104px" size="small">
                <el-option value="chat" label="chat" />
                <el-option value="normal" label="normal" />
                <el-option value="headline" label="headline" />
              </el-select>
              <el-input v-model="msgForm.subject" :placeholder="tr('主题(可选)', 'Subject (opt.)')" style="width: 140px" size="small" />
              <el-input v-model="msgForm.thread" :placeholder="tr('Thread(可选)', 'Thread (opt.)')" class="mono" style="width: 120px" size="small" />
              <el-button size="small" :icon="Delete" @click="clearMessages">{{ tr('清空', 'Clear') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="msgForm.body" :placeholder="tr('输入消息正文后回车发送', 'Type message and press Enter to send')" @keyup.enter="sendMsg" />
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendMsg">{{ tr('发送消息', 'Send') }}</el-button>
            </div>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="messages" height="100%" border stripe size="small" :empty-text="tr('暂无收发消息', 'No messages yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
              <el-table-column :label="tr('方向', 'Dir')" width="68" align="center">
                <template #default="{ row }"><el-tag :type="row.direction === 'out' ? 'primary' : 'success'" size="small">{{ row.direction === 'out' ? tr('发出', 'OUT') : tr('收到', 'IN') }}</el-tag></template>
              </el-table-column>
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="76" align="center" class-name="mono" />
              <el-table-column prop="from" label="From" min-width="150" class-name="mono" />
              <el-table-column prop="to" label="To" min-width="150" class-name="mono" />
              <el-table-column :label="tr('正文', 'Body')" min-width="220">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-word">{{ row.body }}</div></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('名册与在线状态', 'Roster & Presence')" name="roster">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr(`名册 Roster (${roster.length})`, `Roster (${roster.length})`) }}</span>
              <div class="toolbar-group">
                <el-input v-model="rosterForm.jid" :placeholder="tr('联系人 JID', 'Contact JID')" class="mono" style="width: 170px" size="small" />
                <el-input v-model="rosterForm.name" :placeholder="tr('备注名', 'Alias')" style="width: 100px" size="small" />
                <el-input v-model="rosterForm.group" :placeholder="tr('分组', 'Group')" style="width: 100px" size="small" />
                <el-button size="small" type="primary" :icon="Plus" @click="saveRosterItem">{{ tr('添加/更新', 'Add / Update') }}</el-button>
                <el-button size="small" :icon="Refresh" @click="fetchRoster">{{ tr('拉取名册', 'Fetch Roster') }}</el-button>
              </div>
            </div>
            <el-table :data="roster" border stripe size="small" max-height="170" :empty-text="tr('点击「拉取名册」获取 jabber:iq:roster', 'Click Fetch Roster to load jabber:iq:roster')">
              <el-table-column prop="jid" label="JID" min-width="180" class-name="mono" />
              <el-table-column prop="name" :label="tr('名称', 'Name')" width="120" />
              <el-table-column prop="subscription" :label="tr('订阅', 'Sub')" width="90" align="center" class-name="mono" />
              <el-table-column :label="tr('分组', 'Groups')" min-width="120">
                <template #default="{ row }">{{ (row.groups || []).join(', ') || '-' }}</template>
              </el-table-column>
              <el-table-column :label="tr('操作', 'Actions')" width="128" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" @click="msgForm.to = row.jid; tab = 'chat'">{{ tr('聊天', 'Chat') }}</el-button>
                  <el-button link type="danger" size="small" @click="removeRosterItem(row.jid)">{{ tr('删', 'Del') }}</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('发布与查看 Presence', 'Publish & Inspect Presence') }}</span></div>
            <el-form inline label-width="76px" style="margin-bottom: 8px">
              <el-form-item :label="tr('类型', 'Type')">
                <el-select v-model="presForm.type" style="width: 128px" size="small">
                  <el-option value="" :label="tr('available (上线)', 'available')" />
                  <el-option value="unavailable" :label="tr('unavailable (离线)', 'unavailable')" />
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
              <el-form-item :label="tr('状态', 'Status')"><el-input v-model="presForm.status" size="small" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('优先级', 'Priority')"><el-input-number v-model="presForm.priority" :min="-128" :max="127" size="small" style="width: 90px" /></el-form-item>
              <el-form-item :label="tr('定向', 'To JID')"><el-input v-model="presForm.to" :placeholder="tr('可选 JID', 'Optional JID')" class="mono" size="small" style="width: 150px" /></el-form-item>
              <el-button size="small" type="primary" :disabled="!running" @click="sendPresence">{{ tr('发布', 'Publish') }}</el-button>
            </el-form>
            <el-table :data="presences" border stripe size="small" max-height="170" :empty-text="tr('暂无联系人在线状态', 'No contact presence yet')">
              <el-table-column prop="jid" label="JID" min-width="200" class-name="mono" />
              <el-table-column prop="type" :label="tr('状态类型', 'Type')" width="110" align="center" class-name="mono" />
              <el-table-column prop="show" label="Show" width="80" align="center" class-name="mono" />
              <el-table-column prop="status" :label="tr('状态文本', 'Status Text')" min-width="140" />
              <el-table-column prop="priority" :label="tr('优先级', 'Prio')" width="70" align="right" class-name="mono" />
              <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="84" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('Ping / Disco / 原始 XML', 'Ping / Disco / Raw XML')" name="tools">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('XEP-0199 Ping & XEP-0030 服务发现 (disco#info)', 'XEP-0199 Ping & XEP-0030 Service Discovery (disco#info)') }}</span></div>
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
              <span class="muted">{{ tr('目标实体', 'Target') }}</span>
              <el-input v-model="targetForm.to" class="mono" style="width: 220px" size="small" />
              <el-button size="small" type="primary" :icon="Connection" :disabled="!running" @click="doPing">{{ tr('发送 Ping', 'Send Ping') }}</el-button>
              <el-button size="small" :disabled="!running" @click="doDisco">{{ tr('查询 disco#info', 'Query disco#info') }}</el-button>
              <span v-if="lastPingMs !== null" class="mono" style="font-size: 12px; color: var(--ok)">RTT = {{ lastPingMs.toFixed(2) }} ms</span>
            </div>
            <div v-if="discoInfo" style="font-size: 12px">
              <div class="muted" style="margin-bottom: 4px">{{ tr('来源：', 'From: ') }}<span class="mono">{{ discoInfo.from }}</span></div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap">
                <el-tag v-for="f in (discoInfo.features || [])" :key="f" size="small" class="mono">{{ f }}</el-tag>
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('自定义原始 XML 节（可测试畸形 XML / 扩展节）', 'Custom Raw XML Stanza (for malformed XML / extensions)') }}</span></div>
            <el-input v-model="rawXML" type="textarea" :rows="4" class="mono" :placeholder="tr('输入原始 XML 节', 'Enter raw XML stanza')" />
            <div style="margin-top: 8px">
              <el-button type="primary" size="small" :disabled="!running" @click="sendRaw">{{ tr('发送原始 XML', 'Send Raw XML') }}</el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
