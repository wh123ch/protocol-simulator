<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('clients')
const configPath = ref('')
const listenAddr = ref('')
const clients = ref([])
const subs = ref([])
const retained = ref([])
const stats = reactive({
  activeClients: 0,
  totalConns: 0,
  publishedIn: 0,
  deliveredOut: 0,
  retainedCount: 0,
  subCount: 0,
  errorCount: 0,
})

const config = reactive({
  host: '0.0.0.0',
  port: 1883,
  allowAnonymous: true,
  users: [],
  allowV311: true,
  allowV5: true,
  maxQoS: 2,
  retainAvailable: true,
  wildcardAvailable: true,
  sharedSubAvailable: true,
  maxPacketSize: 262144,
  topicAliasMax: 16,
  receiveMaximum: 100,
  serverKeepAlive: 0,
  enforceKeepAlive: true,
  maxConnections: 100,
  sessionExpiryDefaultSec: 3600,
})

const pubTopic = ref('broker/notice')
const pubPayload = ref('{"status":"ok"}')
const pubQoS = ref(1)
const pubRetain = ref(false)

function buildConfigPayload() {
  return { ...config, users: config.users.map((u) => ({ ...u })) }
}
defineExpose({ buildConfigPayload })

function applyServerConfig(c) {
  if (!c) return
  Object.assign(config, c)
  config.users = Array.isArray(c.users) ? c.users.map((u) => ({ ...u })) : []
}

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyServerConfig(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    listenAddr.value = snap.listenAddr || ''
    clients.value = Array.isArray(snap.clients) ? snap.clients : []
    subs.value = Array.isArray(snap.subs) ? snap.subs : []
    retained.value = Array.isArray(snap.retained) ? snap.retained : []
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) {
    ElMessage.error(tr(`加载 MQTT Broker 状态失败: ${formatError(e)}`, `Failed to load MQTT Broker status: ${formatError(e)}`))
  }
}

async function onBrokerPublish() {
  try {
    await invoke('broker_publish', {
      topic: pubTopic.value,
      payload: pubPayload.value,
      qos: Number(pubQoS.value),
      retain: pubRetain.value,
    })
    ElMessage.success(tr(`已向 ${pubTopic.value} 广播消息`, `Published message to ${pubTopic.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onKick(clientId) {
  try {
    await invoke('kick_client', { clientId })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearRetained(topic) {
  try {
    await invoke('clear_retained', { topic })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('配置已保存至 mqtt-server.json', 'Configuration saved to mqtt-server.json'))
    await loadSnapshot(true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigAs() {
  try {
    const p = await saveTextFile('mqtt-server.json', '')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = res.configPath
    ElMessage.success(tr(`已保存: ${res.configPath}`, `Saved: ${res.configPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadConfigFile() {
  try {
    const p = await openTextFile()
    if (!p) return
    const res = await invoke('load_config_file', { path: p })
    configPath.value = res.configPath
    applyServerConfig(res.config)
    ElMessage.success(tr(`已加载: ${res.configPath}`, `Loaded: ${res.configPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfig() {
  try {
    applyServerConfig(await invoke('reset_config'))
    ElMessage.success(tr('已恢复默认配置', 'Restored default configuration'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addUser() {
  config.users.push({ username: '', password: '', role: 'device' })
}
function removeUser(i) {
  config.users.splice(i, 1)
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mqtt:clients', (l) => { if (Array.isArray(l)) clients.value = l }))
  unsubs.push(onEvent('mqtt:subs', (l) => { if (Array.isArray(l)) subs.value = l }))
  unsubs.push(onEvent('mqtt:retained', (l) => { if (Array.isArray(l)) retained.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('在线客户端与发布', 'Clients & Publish')" name="clients">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('在线客户端', 'Connected Clients') }}</div><div class="stat-val ok">{{ clients.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('订阅数', 'Subscriptions') }}</div><div class="stat-val">{{ subs.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('入站 / 转发', 'Inbound / Outbound') }}</div><div class="stat-val">{{ stats.publishedIn }} / {{ stats.deliveredOut }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('保留消息 / 错误', 'Retained / Errors') }}</div><div class="stat-val" :class="stats.errorCount ? 'err' : ''">{{ retained.length }} / {{ stats.errorCount }}</div></div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">{{ tr('监听：', 'Listen: ') }}<span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span></span>
          <el-input v-model="pubTopic" size="small" style="width: 150px" :placeholder="tr('发布主题', 'Topic')" />
          <el-input v-model="pubPayload" size="small" style="width: 180px" :placeholder="tr('载荷内容', 'Payload')" />
          <el-select v-model="pubQoS" size="small" style="width: 80px">
            <el-option :value="0" label="QoS 0" />
            <el-option :value="1" label="QoS 1" />
            <el-option :value="2" label="QoS 2" />
          </el-select>
          <el-checkbox v-model="pubRetain" size="small">Retain</el-checkbox>
          <el-button size="small" type="primary" @click="onBrokerPublish">{{ tr('Broker 下发', 'Broker Publish') }}</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>

      <div class="table-scroll">
        <el-table :data="clients" border stripe size="small" height="100%" :empty-text="tr('暂无 MQTT 客户端连接', 'No MQTT client connections')">
          <el-table-column prop="clientId" label="ClientID" min-width="150" class-name="mono" />
          <el-table-column prop="version" :label="tr('版本', 'Version')" width="84" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote Addr')" min-width="140" class-name="mono" />
          <el-table-column prop="username" :label="tr('用户名', 'User')" width="100" />
          <el-table-column label="Clean" width="68" align="center">
            <template #default="{ row }">{{ mapStatus(row.cleanSession ? '是' : '否') }}</template>
          </el-table-column>
          <el-table-column prop="keepAlive" label="KA(s)" width="70" class-name="mono" />
          <el-table-column prop="subCount" :label="tr('订阅', 'Subs')" width="64" class-name="mono" />
          <el-table-column :label="tr('遗嘱', 'Will')" width="64" align="center">
            <template #default="{ row }">{{ row.hasWill ? tr('有', 'Yes') : '-' }}</template>
          </el-table-column>
          <el-table-column prop="lastActiveAt" :label="tr('最近活跃', 'Last Active')" width="104" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="78" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="danger" link @click="onKick(row.clientId)">{{ tr('踢出', 'Kick') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('订阅与保留消息', 'Subscriptions & Retained')" name="subs">
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; height: 100%; min-height: 0">
        <div style="display: flex; flex-direction: column; min-height: 0">
          <div class="section-title">{{ tr('活动订阅', 'Active Subscriptions') }} ({{ subs.length }})</div>
          <el-table :data="subs" border stripe size="small" height="100%">
            <el-table-column prop="clientId" label="ClientID" width="140" class-name="mono" />
            <el-table-column prop="filter" :label="tr('过滤器', 'Filter')" min-width="150" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column :label="tr('v5 选项', 'v5 Opts')" width="95">
              <template #default="{ row }"><span class="muted">{{ row.noLocal ? 'NL ' : '' }}{{ row.rap ? 'RAP' : '' }}</span></template>
            </el-table-column>
          </el-table>
        </div>
        <div style="display: flex; flex-direction: column; min-height: 0">
          <div class="section-title">{{ tr('保留消息 Retained', 'Retained Messages') }} ({{ retained.length }})</div>
          <el-table :data="retained" border stripe size="small" height="100%">
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="140" class-name="mono" />
            <el-table-column prop="payload" :label="tr('载荷', 'Payload')" min-width="140" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column :label="tr('操作', 'Action')" width="72">
              <template #default="{ row }">
                <el-button size="small" type="danger" link @click="onClearRetained(row.topic)">{{ tr('清除', 'Clear') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('认证账号', 'Auth Accounts')" name="users">
      <div class="toolbar">
        <el-checkbox v-model="config.allowAnonymous">{{ tr('允许匿名连接', 'Allow anonymous connections') }}</el-checkbox>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <el-table :data="config.users" border stripe size="small" max-height="300">
        <el-table-column :label="tr('用户名', 'Username')" width="180"><template #default="{ row }"><el-input v-model="row.username" size="small" /></template></el-table-column>
        <el-table-column :label="tr('密码', 'Password')" width="180"><template #default="{ row }"><el-input v-model="row.password" size="small" show-password /></template></el-table-column>
        <el-table-column :label="tr('角色', 'Role')" width="140"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="78"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeUser($index)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置文件：', 'Config file: ') }}<span class="mono">{{ configPath || 'mqtt-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">{{ tr('导入配置', 'Import Config') }}</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button size="small" @click="onResetConfig">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="175px" size="small" :inline="true">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('允许 v3.1.1', 'Allow v3.1.1')"><el-switch v-model="config.allowV311" /></el-form-item>
          <el-form-item :label="tr('允许 v5.0', 'Allow v5.0')"><el-switch v-model="config.allowV5" /></el-form-item>
          <el-form-item :label="tr('最大 QoS', 'Max QoS')"><el-select v-model="config.maxQoS" style="width: 90px"><el-option :value="0" label="0" /><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item>
          <el-form-item :label="tr('支持 Retain', 'Retain Available')"><el-switch v-model="config.retainAvailable" /></el-form-item>
          <el-form-item :label="tr('支持通配符', 'Wildcard Sub')"><el-switch v-model="config.wildcardAvailable" /></el-form-item>
          <el-form-item :label="tr('支持共享订阅', 'Shared Sub')"><el-switch v-model="config.sharedSubAvailable" /></el-form-item>
          <el-form-item :label="tr('强制 KeepAlive 1.5x', 'Enforce KeepAlive 1.5x')"><el-switch v-model="config.enforceKeepAlive" /></el-form-item>
          <el-form-item label="Server KeepAlive(s)"><el-input-number v-model="config.serverKeepAlive" :min="0" :max="65535" /></el-form-item>
          <el-form-item :label="tr('Topic Alias 上限', 'Topic Alias Max')"><el-input-number v-model="config.topicAliasMax" :min="0" :max="65535" /></el-form-item>
          <el-form-item :label="tr('最大包长度(B)', 'Max Packet Size (B)')"><el-input-number v-model="config.maxPacketSize" :min="64" :max="4194304" :step="1024" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
