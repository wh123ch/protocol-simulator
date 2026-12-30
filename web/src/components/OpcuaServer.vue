<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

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
    ElMessage.error(tr(`加载 OPC UA 状态失败: ${formatError(e)}`, `Failed to load OPC UA status: ${formatError(e)}`))
  }
}

async function onWriteNode() {
  try {
    await invoke('write_node', {
      nodeId: editNodeId.value,
      dataType: editType.value,
      value: editVal.value,
    })
    ElMessage.success(tr(`已更新节点 ${editNodeId.value}`, `Updated node ${editNodeId.value}`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('配置已保存至 opcua-server.json', 'Configuration saved to opcua-server.json'))
    await loadSnapshot(true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSaveConfigAs() {
  try {
    const p = await pickSaveFile('opcua-server.json', '*.json')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = res.configPath
    ElMessage.success(tr(`已保存: ${res.configPath}`, `Saved: ${res.configPath}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onLoadConfigFile() {
  try {
    const p = await pickOpenFile(tr('导入 OPC UA 配置', 'Import OPC UA Config'), '*.json')
    if (!p) return
    const res = await invoke('load_config_file', { path: p })
    configPath.value = res.configPath
    applyServerConfig(res.config)
    ElMessage.success(tr(`已加载: ${res.configPath}`, `Loaded: ${res.configPath}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onResetConfig() {
  try {
    applyServerConfig(await invoke('reset_config'))
    ElMessage.success(tr('已恢复默认配置', 'Restored default configuration'))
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
    <el-tab-pane :label="tr('会话与统计', 'Sessions & Stats')" name="sessions">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('TCP 连接 / 会话', 'TCP Connections / Sessions') }}</div><div class="stat-val">{{ stats.activeConns }} / {{ sessions.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('活动订阅', 'Active Subscriptions') }}</div><div class="stat-val ok">{{ stats.subscriptions }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('总请求 / 推送通知', 'Total Requests / Notifications') }}</div><div class="stat-val">{{ stats.requests }} / {{ stats.notifications }}</div></div>
        <div class="stat-card"><div class="stat-label">ServiceFault</div><div class="stat-val" :class="stats.faults ? 'err' : ''">{{ stats.faults }}</div></div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">{{ tr('Endpoint：', 'Endpoint: ') }}<span class="mono">{{ endpointUrl || `opc.tcp://${config.host}:${config.port}${config.endpointPath}` }}</span></span>
          <el-tag v-if="config.allowNone" size="small" type="info">None</el-tag>
          <el-tag v-if="config.allowBasic256Sha256" size="small" type="success">Basic256Sha256</el-tag>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>

      <div class="table-scroll">
        <el-table :data="sessions" border stripe size="small" height="100%" :empty-text="tr('暂无 OPC UA 会话', 'No OPC UA sessions')">
          <el-table-column prop="sessionId" label="SessionId" width="100" class-name="mono" />
          <el-table-column prop="name" :label="tr('会话名称', 'Session Name')" min-width="140" />
          <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote Address')" min-width="140" class-name="mono" />
          <el-table-column prop="user" :label="tr('用户', 'User')" width="100" />
          <el-table-column prop="policy" :label="tr('安全策略', 'Security Policy')" width="145" class-name="mono" />
          <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="120" class-name="mono" />
          <el-table-column :label="tr('激活', 'Active')" width="75" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.activated ? 'success' : 'warning'">{{ mapStatus(row.activated ? '是' : '否') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="subCount" :label="tr('订阅', 'Subs')" width="68" align="center" />
          <el-table-column prop="lastReqAt" :label="tr('最近请求', 'Last Request')" width="115" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('地址空间实时监控', 'Address Space Live')" name="live">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-input v-model="editNodeId" size="small" style="width: 220px" class="mono" placeholder="ns=2;s=Simulation/Setpoint" />
          <el-select v-model="editType" size="small" style="width: 100px">
            <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
          </el-select>
          <el-input v-model="editVal" size="small" style="width: 110px" class="mono" />
          <el-button size="small" type="primary" @click="onWriteNode">{{ tr('修改节点值', 'Write Value') }}</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="nodes" border stripe size="small" height="100%">
          <el-table-column prop="nodeId" label="NodeId" min-width="220" class-name="mono" />
          <el-table-column prop="displayName" :label="tr('名称', 'Name')" width="130" />
          <el-table-column prop="dataType" :label="tr('类型', 'Type')" width="85" class-name="mono" />
          <el-table-column prop="value" :label="tr('当前值', 'Value')" min-width="140" class-name="mono" />
          <el-table-column :label="tr('属性', 'Access')" width="110">
            <template #default="{ row }">
              <span class="muted">{{ row.writable ? 'RW' : 'RO' }}{{ row.historizing ? ' · HIST' : '' }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="historyLen" :label="tr('历史条数', 'History')" width="85" align="center" />
          <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated At')" width="105" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真节点配置', 'Simulation Nodes')" name="nodes">
      <div class="toolbar">
        <span class="muted">{{ tr('定义 ns=2 仿真变量节点（修改后点击“保存配置”生效）', 'Define ns=2 simulation variable nodes (click "Save Config" to apply)') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addNode">{{ tr('新增节点', 'Add Node') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="config.nodes" border stripe size="small" height="100%">
          <el-table-column label="NodeId" min-width="200"><template #default="{ row }"><el-input v-model="row.nodeId" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="BrowseName" width="130"><template #default="{ row }"><el-input v-model="row.browseName" size="small" /></template></el-table-column>
          <el-table-column :label="tr('类型', 'Type')" width="100">
            <template #default="{ row }">
              <el-select v-model="row.dataType" size="small">
                <el-option v-for="t in ['Boolean', 'Int32', 'UInt32', 'Float', 'Double', 'String']" :key="t" :value="t" :label="t" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="tr('初始值', 'Initial')" width="95"><template #default="{ row }"><el-input v-model="row.initial" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('可写', 'Writable')" width="78" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
          <el-table-column :label="tr('历史', 'History')" width="70" align="center"><template #default="{ row }"><el-checkbox v-model="row.historizing" /></template></el-table-column>
          <el-table-column :label="tr('仿真', 'Sim')" width="60" align="center"><template #default="{ row }"><el-checkbox v-model="row.autoSim" /></template></el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="70" fixed="right"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeNode($index)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('账号与服务配置', 'Accounts & Server')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置文件：', 'Config file: ') }}<span class="mono">{{ configPath || 'opcua-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">{{ tr('导入配置', 'Import Config') }}</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button size="small" @click="onResetConfig">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="165px" size="small" :inline="true">
          <el-form-item :label="tr('监听地址', 'Bind Address')"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('Endpoint 路径', 'Endpoint Path')"><el-input v-model="config.endpointPath" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('仿真间隔(ms)', 'Sim Interval (ms)')"><el-input-number v-model="config.simIntervalMs" :min="200" :max="60000" :step="200" /></el-form-item>
          <el-form-item :label="tr('历史缓存条数', 'History Limit')"><el-input-number v-model="config.historyMaxPerNode" :min="10" :max="10000" /></el-form-item>
          <el-form-item :label="tr('允许 None', 'Allow None')"><el-switch v-model="config.allowNone" /></el-form-item>
          <el-form-item :label="tr('允许 Basic256Sha256', 'Allow Basic256Sha256')"><el-switch v-model="config.allowBasic256Sha256" /></el-form-item>
          <el-form-item :label="tr('允许匿名登录', 'Allow Anonymous')"><el-switch v-model="config.allowAnonymous" /></el-form-item>
        </el-form>
      </div>
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('UserNameIdentityToken 账号', 'UserNameIdentityToken Accounts') }}</span>
          <el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="200">
          <el-table-column :label="tr('用户名', 'Username')" width="180"><template #default="{ row }"><el-input v-model="row.username" size="small" /></template></el-table-column>
          <el-table-column :label="tr('密码', 'Password')" width="180"><template #default="{ row }"><el-input v-model="row.password" size="small" show-password /></template></el-table-column>
          <el-table-column :label="tr('角色', 'Role')" width="140"><template #default="{ row }"><el-input v-model="row.role" size="small" /></template></el-table-column>
          <el-table-column :label="tr('操作', 'Action')" width="75"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="removeUser($index)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
