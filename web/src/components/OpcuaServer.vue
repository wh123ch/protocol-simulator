<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({
  running: Boolean,
})

const tab = ref('sessions')
const configPath = ref('')
const endpointUrl = ref('')
const sessions = ref([])
const nodes = ref([])
const stats = reactive({
  activeConns: 0,
  activeSessions: 0,
  subscriptions: 0,
  requests: 0,
  faults: 0,
  notifications: 0,
})

const config = reactive({
  host: '0.0.0.0',
  port: 4840,
  endpointPath: '/protosim',
  applicationUri: 'urn:protosim:opcua:server',
  productUri: 'urn:protosim:opcua',
  applicationName: 'ProtoSim OPC UA Server',
  allowNone: true,
  allowBasic256Sha256: true,
  allowAnonymous: true,
  users: [],
  maxSessions: 32,
  sessionTimeoutMs: 60000,
  maxSubscriptionsPerSession: 16,
  simIntervalMs: 1000,
  historyMaxPerNode: 200,
  nodes: [],
})

const editNodeId = ref('ns=2;s=Simulation/Setpoint')
const editType = ref('Double')
const editVal = ref('32.5')

function buildConfigPayload() {
  return {
    ...config,
    users: config.users.map((u) => ({ ...u })),
    nodes: config.nodes.map((n) => ({ ...n })),
  }
}
defineExpose({ buildConfigPayload })

function applyServerConfig(c) {
  if (!c) return
  Object.assign(config, c)
  config.users = Array.isArray(c.users) ? c.users.map((u) => ({ ...u })) : []
  config.nodes = Array.isArray(c.nodes) ? c.nodes.map((n) => ({ ...n })) : []
}

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyServerConfig(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    endpointUrl.value = snap.endpointUrl || ''
    sessions.value = Array.isArray(snap.sessions) ? snap.sessions : []
    nodes.value = Array.isArray(snap.nodes) ? snap.nodes : []
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) {
    ElMessage.error(`加载 OPC UA 状态失败: ${formatError(e)}`)
  }
}

async function onWriteNode() {
  try {
    await invoke('write_node', {
      nodeId: editNodeId.value,
      dataType: editType.value,
      value: editVal.value,
    })
    ElMessage.success(`已更新节点 ${editNodeId.value}`)
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success('配置已保存至 opcua-server.json')
    await loadSnapshot(true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveConfigAs() {
  try {
    const p = await pickSaveFile('opcua-server.json', '*.json')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = res.configPath
    ElMessage.success(`已保存: ${res.configPath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onLoadConfigFile() {
  try {
    const p = await pickOpenFile('导入 OPC UA 配置', '*.json')
    if (!p) return
    const res = await invoke('load_config_file', { path: p })
    configPath.value = res.configPath
    applyServerConfig(res.config)
    ElMessage.success(`已加载: ${res.configPath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onResetConfig() {
  try {
    applyServerConfig(await invoke('reset_config'))
    ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addUser() { config.users.push({ username: '', password: '', role: 'operator' }) }
function removeUser(i) { config.users.splice(i, 1) }

function addNode() {
  config.nodes.push({
    nodeId: `ns=2;s=Simulation/Var${config.nodes.length + 1}`,
    browseName: `Var${config.nodes.length + 1}`,
    displayName: `Var${config.nodes.length + 1}`,
    description: '',
    dataType: 'Double',
    initial: '0',
    writable: true,
    historizing: true,
    autoSim: false,
  })
}
function removeNode(i) { config.nodes.splice(i, 1) }

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('opcua:sessions', (l) => { if (Array.isArray(l)) sessions.value = l }))
  unsubs.push(onEvent('opcua:nodes', (l) => { if (Array.isArray(l)) nodes.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="会话与统计" name="sessions">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">TCP 连接 / 会话</div><div class="stat-val">{{ stats.activeConns }} / {{ sessions.length }}</div></div>
        <div class="stat-card"><div class="stat-label">活动订阅</div><div class="stat-val ok">{{ stats.subscriptions }}</div></div>
        <div class="stat-card"><div class="stat-label">总请求 / 推送通知</div><div class="stat-val">{{ stats.requests }} / {{ stats.notifications }}</div></div>
        <div class="stat-card"><div class="stat-label">ServiceFault</div><div class="stat-val" :class="stats.faults ? 'err' : ''">{{ stats.faults }}</div></div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">Endpoint：<span class="mono">{{ endpointUrl || `opc.tcp://${config.host}:${config.port}${config.endpointPath}` }}</span></span>
          <el-tag v-if="config.allowNone" size="small" type="info">None</el-tag>
          <el-tag v-if="config.allowBasic256Sha256" size="small" type="success">Basic256Sha256</el-tag>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>

      <div class="table-scroll">
        <el-table :data="sessions" border stripe size="small" height="100%" empty-text="暂无 OPC UA 会话">
          <el-table-column prop="sessionId" label="SessionId" width="100" class-name="mono" />
          <el-table-column prop="name" label="会话名称" min-width="140" />
          <el-table-column prop="remoteAddr" label="远端地址" min-width="140" class-name="mono" />
          <el-table-column prop="user" label="用户" width="100" />
          <el-table-column prop="policy" label="安全策略" width="130" class-name="mono" />
          <el-table-column prop="mode" label="模式" width="120" class-name="mono" />
          <el-table-column label="激活" width="65" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.activated ? 'success' : 'warning'">{{ row.activated ? '是' : '否' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="subCount" label="订阅" width="60" align="center" />
          <el-table-column prop="lastReqAt" label="最近请求" width="90" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="地址空间实时监控" name="live">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-input v-model="editNodeId" size="small" style="width: 220px" class="mono" placeholder="ns=2;s=Simulation/Setpoint" />
          <el-select v-model="editType" size="small" style="width: 100px">
            <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
          </el-select>
          <el-input v-model="editVal" size="small" style="width: 110px" class="mono" />
          <el-button size="small" type="primary" @click="onWriteNode">修改节点值</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="nodes" border stripe size="small" height="100%">
          <el-table-column prop="nodeId" label="NodeId" min-width="220" class-name="mono" />
          <el-table-column prop="displayName" label="名称" width="130" />
          <el-table-column prop="dataType" label="类型" width="85" class-name="mono" />
          <el-table-column prop="value" label="当前值" min-width="140" class-name="mono" />
          <el-table-column label="属性" width="110">
            <template #default="{ row }">
              <span class="muted">{{ row.writable ? 'RW' : 'RO' }}{{ row.historizing ? ' · HIST' : '' }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="historyLen" label="历史条数" width="80" align="center" />
          <el-table-column prop="updatedAt" label="更新时间" width="90" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="仿真节点配置" name="nodes">
      <div class="toolbar">
        <span class="muted">定义 ns=2 仿真变量节点（修改后点击“保存配置”生效）</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addNode">新增节点</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="config.nodes" border stripe size="small" height="100%">
          <el-table-column label="NodeId" min-width="200"><template #default="{ row }"><el-input v-model="row.nodeId" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="BrowseName" width="130"><template #default="{ row }"><el-input v-model="row.browseName" size="small" /></template></el-table-column>
          <el-table-column label="类型" width="100">
            <template #default="{ row }">
              <el-select v-model="row.dataType" size="small">
                <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="初始值" width="95"><template #default="{ row }"><el-input v-model="row.initial" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="可写" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
          <el-table-column label="历史" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.historizing" /></template></el-table-column>
          <el-table-column label="仿真" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.autoSim" /></template></el-table-column>
          <el-table-column label="操作" width="55" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeNode($index)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="账号与服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置文件：<span class="mono">{{ configPath || 'opcua-server.json' }}</span></span>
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
          <el-form-item label="Endpoint 路径"><el-input v-model="config.endpointPath" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="仿真间隔(ms)"><el-input-number v-model="config.simIntervalMs" :min="200" :max="60000" :step="200" /></el-form-item>
          <el-form-item label="历史缓存条数"><el-input-number v-model="config.historyMaxPerNode" :min="10" :max="10000" /></el-form-item>
          <el-form-item label="允许 None"><el-switch v-model="config.allowNone" /></el-form-item>
          <el-form-item label="允许 Basic256Sha256"><el-switch v-model="config.allowBasic256Sha256" /></el-form-item>
          <el-form-item label="允许匿名登录"><el-switch v-model="config.allowAnonymous" /></el-form-item>
        </el-form>
      </div>
      <div class="section-card">
        <div class="section-title">
          <span>UserNameIdentityToken 账号</span>
          <el-button size="small" :icon="Plus" @click="addUser">新增账号</el-button>
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="200">
          <el-table-column label="用户名" width="180"><template #default="{ row }"><el-input v-model="row.username" size="small" /></template></el-table-column>
          <el-table-column label="密码" width="180"><template #default="{ row }"><el-input v-model="row.password" size="small" show-password /></template></el-table-column>
          <el-table-column label="角色" width="140"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
          <el-table-column label="操作" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeUser($index)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
