<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'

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
    ElMessage.error(`加载 MQTT Broker 状态失败: ${formatError(e)}`)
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
    ElMessage.success(`已向 ${pubTopic.value} 广播消息`)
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
    ElMessage.success('配置已保存至 mqtt-server.json')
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
    ElMessage.success(`已保存: ${res.configPath}`)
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
    ElMessage.success(`已加载: ${res.configPath}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfig() {
  try {
    applyServerConfig(await invoke('reset_config'))
    ElMessage.success('已恢复默认配置')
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
    <el-tab-pane label="在线客户端与发布" name="clients">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">在线客户端</div><div class="stat-val ok">{{ clients.length }}</div></div>
        <div class="stat-card"><div class="stat-label">订阅数</div><div class="stat-val">{{ subs.length }}</div></div>
        <div class="stat-card"><div class="stat-label">入站 / 转发</div><div class="stat-val">{{ stats.publishedIn }} / {{ stats.deliveredOut }}</div></div>
        <div class="stat-card"><div class="stat-label">保留消息 / 错误</div><div class="stat-val" :class="stats.errorCount ? 'err' : ''">{{ retained.length }} / {{ stats.errorCount }}</div></div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">监听：<span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span></span>
          <el-input v-model="pubTopic" size="small" style="width: 150px" placeholder="发布主题" />
          <el-input v-model="pubPayload" size="small" style="width: 180px" placeholder="载荷内容" />
          <el-select v-model="pubQoS" size="small" style="width: 80px">
            <el-option :value="0" label="QoS 0" />
            <el-option :value="1" label="QoS 1" />
            <el-option :value="2" label="QoS 2" />
          </el-select>
          <el-checkbox v-model="pubRetain" size="small">Retain</el-checkbox>
          <el-button size="small" type="primary" @click="onBrokerPublish">Broker 下发</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>

      <div class="table-scroll">
        <el-table :data="clients" border stripe size="small" height="100%" empty-text="暂无 MQTT 客户端连接">
          <el-table-column prop="clientId" label="ClientID" min-width="150" class-name="mono" />
          <el-table-column prop="version" label="版本" width="80" class-name="mono" />
          <el-table-column prop="remoteAddr" label="远端地址" min-width="140" class-name="mono" />
          <el-table-column prop="username" label="用户名" width="100" />
          <el-table-column label="Clean" width="65" align="center">
            <template #default="{ row }">{{ row.cleanSession ? '是' : '否' }}</template>
          </el-table-column>
          <el-table-column prop="keepAlive" label="KA(s)" width="70" class-name="mono" />
          <el-table-column prop="subCount" label="订阅" width="60" class-name="mono" />
          <el-table-column label="遗嘱" width="60" align="center">
            <template #default="{ row }">{{ row.hasWill ? '有' : '-' }}</template>
          </el-table-column>
          <el-table-column prop="lastActiveAt" label="最近活跃" width="90" class-name="mono" />
          <el-table-column label="操作" width="70" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="danger" link @click="onKick(row.clientId)">踢出</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="订阅与保留消息" name="subs">
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; height: 100%; min-height: 0">
        <div style="display: flex; flex-direction: column; min-height: 0">
          <div class="section-title">活动订阅 ({{ subs.length }})</div>
          <el-table :data="subs" border stripe size="small" height="100%">
            <el-table-column prop="clientId" label="ClientID" width="140" class-name="mono" />
            <el-table-column prop="filter" label="过滤器" min-width="150" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column label="v5 选项" width="95">
              <template #default="{ row }"><span class="muted">{{ row.noLocal ? 'NL ' : '' }}{{ row.rap ? 'RAP' : '' }}</span></template>
            </el-table-column>
          </el-table>
        </div>
        <div style="display: flex; flex-direction: column; min-height: 0">
          <div class="section-title">保留消息 Retained ({{ retained.length }})</div>
          <el-table :data="retained" border stripe size="small" height="100%">
            <el-table-column prop="topic" label="主题" width="140" class-name="mono" />
            <el-table-column prop="payload" label="载荷" min-width="140" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="55" align="center" />
            <el-table-column label="操作" width="60">
              <template #default="{ row }">
                <el-button size="small" type="danger" link @click="onClearRetained(row.topic)">清除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane label="认证账号" name="users">
      <div class="toolbar">
        <el-checkbox v-model="config.allowAnonymous">允许匿名连接</el-checkbox>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addUser">新增账号</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <el-table :data="config.users" border stripe size="small" max-height="300">
        <el-table-column label="用户名" width="180"><template #default="{ row }"><el-input v-model="row.username" size="small" /></template></el-table-column>
        <el-table-column label="密码" width="180"><template #default="{ row }"><el-input v-model="row.password" size="small" show-password /></template></el-table-column>
        <el-table-column label="角色" width="140"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
        <el-table-column label="操作" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeUser($index)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置文件：<span class="mono">{{ configPath || 'mqtt-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">导入配置</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">另存为</el-button>
          <el-button size="small" @click="onResetConfig">恢复默认</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="140px" size="small" :inline="true">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="允许 v3.1.1"><el-switch v-model="config.allowV311" /></el-form-item>
          <el-form-item label="允许 v5.0"><el-switch v-model="config.allowV5" /></el-form-item>
          <el-form-item label="最大 QoS"><el-select v-model="config.maxQoS" style="width: 90px"><el-option :value="0" label="0" /><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item>
          <el-form-item label="支持 Retain"><el-switch v-model="config.retainAvailable" /></el-form-item>
          <el-form-item label="支持通配符"><el-switch v-model="config.wildcardAvailable" /></el-form-item>
          <el-form-item label="支持共享订阅"><el-switch v-model="config.sharedSubAvailable" /></el-form-item>
          <el-form-item label="强制 KeepAlive 1.5x"><el-switch v-model="config.enforceKeepAlive" /></el-form-item>
          <el-form-item label="Server KeepAlive(s)"><el-input-number v-model="config.serverKeepAlive" :min="0" :max="65535" /></el-form-item>
          <el-form-item label="Topic Alias 上限"><el-input-number v-model="config.topicAliasMax" :min="0" :max="65535" /></el-form-item>
          <el-form-item label="最大包长度(B)"><el-input-number v-model="config.maxPacketSize" :min="64" :max="4194304" :step="1024" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
