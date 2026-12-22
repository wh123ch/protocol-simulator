<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Refresh, Download, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({
  running: Boolean,
})

const tab = ref('conns')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const broadcastMsg = ref('Notice: Scheduled maintenance at 02:00.')

const config = reactive({
  host: '0.0.0.0',
  port: 23,
  hostname: 'ProtoSim-RTU',
  banner: 'ProtocolSim Telnet CLI Simulator (RFC 854/855/857/858/1073/1091)\r\nType \'help\' for available commands.',
  prompt: '>',
  requireAuth: true,
  echoEnabled: true,
  sgaEnabled: true,
  requestNaws: true,
  requestTtype: true,
  maxConnections: 16,
  idleTimeoutSec: 300,
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  users: [],
  commands: [],
})
const whitelistText = ref('127.0.0.1\n::1')
const conns = ref([])
const stats = reactive({
  activeConns: 0,
  loggedInConns: 0,
  totalCommands: 0,
  totalNegs: 0,
  rejectedConns: 0,
  bytesSent: 0,
  bytesRecv: 0,
})

function formatBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function buildConfigPayload() {
  return {
    ...config,
    ipWhitelist: whitelistText.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
    users: (config.users || []).map((u) => ({ ...u })),
    commands: (config.commands || []).map((c) => ({ ...c })),
  }
}
defineExpose({ buildConfigPayload })

function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.users = Array.isArray(snap.config.users) ? snap.config.users.map((u) => ({ ...u })) : []
    config.commands = Array.isArray(snap.config.commands) ? snap.config.commands.map((c) => ({ ...c })) : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
  if (snap.stats) Object.assign(stats, snap.stats)
}

async function loadSnapshot() {
  try {
    applySnapshot(await invoke('get_snapshot'))
  } catch (e) {
    ElMessage.error(`加载 Telnet 服务端状态失败: ${formatError(e)}`)
  }
}

async function onBroadcast() {
  if (!broadcastMsg.value.trim()) return
  try {
    const res = await invoke('broadcast', { message: broadcastMsg.value })
    ElMessage.success(`已向 ${res?.sent ?? 0} 个会话广播消息`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addUser() {
  config.users.push({ enabled: true, username: `user${config.users.length + 1}`, password: '', role: 'operator' })
}

function addCmdRule() {
  config.commands.push({ enabled: true, command: 'show info', matchMode: 'exact', response: 'Custom simulated reply.' })
}

async function onApplyConfig() {
  try {
    const updated = await invoke('update_config', buildConfigPayload())
    if (updated) {
      Object.assign(config, updated)
      whitelistText.value = (updated.ipWhitelist || []).join('\n')
      config.users = Array.isArray(updated.users) ? updated.users.map((u) => ({ ...u })) : []
      config.commands = Array.isArray(updated.commands) ? updated.commands.map((c) => ({ ...c })) : []
    }
    ElMessage.success('配置已应用并保存至 telnet-server.json')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已保存配置: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success('已重新加载配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile('打开 Telnet 服务端配置文件', '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    ElMessage.success(`已切换配置: ${p}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveAsConfigFile() {
  try {
    const p = await pickSaveFile('telnet-server.json', '*.json')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已另存为: ${p}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success('已恢复默认配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('telnet:conns', (payload) => {
    if (!payload) return
    conns.value = Array.isArray(payload.conns) ? payload.conns : []
    if (payload.stats) Object.assign(stats, payload.stats)
  }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Connections & Stats -->
    <el-tab-pane :label="`连接与会话 (${conns.length})`" name="conns">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">活跃会话</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
          <div class="stat-card"><div class="stat-label">已登录</div><div class="stat-val ok">{{ stats.loggedInConns }}</div></div>
          <div class="stat-card"><div class="stat-label">执行命令</div><div class="stat-val">{{ stats.totalCommands }}</div></div>
          <div class="stat-card"><div class="stat-label">IAC 协商</div><div class="stat-val">{{ stats.totalNegs }}</div></div>
          <div class="stat-card"><div class="stat-label">发送流量</div><div class="stat-val">{{ formatBytes(stats.bytesSent) }}</div></div>
          <div class="stat-card"><div class="stat-label">接收流量</div><div class="stat-val">{{ formatBytes(stats.bytesRecv) }}</div></div>
          <div class="stat-card"><div class="stat-label">拒绝连接</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
        </div>
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group" style="flex: 1">
            <span class="muted">系统广播:</span>
            <el-input v-model="broadcastMsg" class="mono" style="flex: 1; max-width: 440px" placeholder="向所有在线 Telnet 客户端推送消息" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onBroadcast">广播</el-button>
          </div>
          <span v-if="listenAddr" class="muted mono">当前监听: {{ listenAddr }}</span>
        </div>
        <div class="table-scroll">
          <el-table :data="conns" height="100%" border stripe size="small" empty-text="暂无 Telnet 客户端连接">
            <el-table-column prop="id" label="ID" width="54" align="center" class-name="mono" />
            <el-table-column prop="remoteAddr" label="客户端地址" min-width="145" class-name="mono" />
            <el-table-column label="用户" width="96" class-name="mono"><template #default="{ row }">{{ row.username || '-' }}</template></el-table-column>
            <el-table-column label="认证" width="70" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.loggedIn ? 'success' : 'info'">{{ row.loggedIn ? '已登录' : '待认证' }}</el-tag></template>
            </el-table-column>
            <el-table-column label="终端 (TTYPE)" width="125" class-name="mono"><template #default="{ row }">{{ row.termType || '-' }}</template></el-table-column>
            <el-table-column label="窗口 (NAWS)" width="96" align="center" class-name="mono">
              <template #default="{ row }">{{ row.cols ? `${row.cols}×${row.rows}` : '-' }}</template>
            </el-table-column>
            <el-table-column label="选项" width="92" align="center" class-name="mono">
              <template #default="{ row }">{{ `${row.echo ? 'E' : '-'}/${row.sga ? 'S' : '-'}` }}</template>
            </el-table-column>
            <el-table-column prop="commands" label="命令" width="60" align="right" class-name="mono" />
            <el-table-column label="发/收" width="120" align="right" class-name="mono">
              <template #default="{ row }">{{ formatBytes(row.bytesSent) }}/{{ formatBytes(row.bytesRecv) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="66" align="center">
              <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">断开</el-button></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Custom Command Rules -->
    <el-tab-pane :label="`模拟命令规则 (${config.commands.length})`" name="commands">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted" style="font-size: 12px">安全模拟 Shell：绝不调用宿主机系统命令；自定义规则优先于内置命令（help/show/whoami/ping/echo 等）。</span>
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addCmdRule">新增规则</el-button>
            <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">应用并保存</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.commands" height="100%" border stripe size="small" empty-text="暂无自定义命令规则">
            <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="命令触发词" width="170"><template #default="{ row }"><el-input v-model="row.command" class="mono" /></template></el-table-column>
            <el-table-column label="匹配" width="96">
              <template #default="{ row }">
                <el-select v-model="row.matchMode" style="width: 100%">
                  <el-option value="exact" label="精确" />
                  <el-option value="prefix" label="前缀" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="返回内容 (支持多行)" min-width="260">
              <template #default="{ row }"><el-input v-model="row.response" type="textarea" :rows="2" class="mono" /></template>
            </el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.commands.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Accounts -->
    <el-tab-pane :label="`登录账号 (${config.users.length})`" name="users">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <el-switch v-model="config.requireAuth" active-text="要求 login:/Password: 认证" inactive-text="免密直接进入提示符" />
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addUser">新增账号</el-button>
            <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">应用并保存</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.users" height="100%" border stripe size="small" empty-text="暂无登录账号">
            <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column label="用户名" width="160"><template #default="{ row }"><el-input v-model="row.username" class="mono" /></template></el-table-column>
            <el-table-column label="密码" width="180"><template #default="{ row }"><el-input v-model="row.password" show-password class="mono" /></template></el-table-column>
            <el-table-column label="角色" width="130">
              <template #default="{ row }">
                <el-select v-model="row.role" style="width: 100%">
                  <el-option value="admin" label="admin" />
                  <el-option value="operator" label="operator" />
                  <el-option value="viewer" label="viewer" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column width="56" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.users.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
        <div class="muted" style="font-size: 11px">提示：密码输入期间自动抑制回显，且报文日志中已脱敏为 <span class="mono">******</span>。</div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Service Config -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (telnet-server.json)，启动不存在自动生成</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">保存</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">重新加载</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">打开其他配置</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">另存为</el-button>
            <el-button @click="onResetConfigPath">恢复默认</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">默认路径：{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">监听、选项协商与安全参数</div>
          <el-form label-width="145px" style="max-width: 820px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="传输层协议"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="设备主机名"><el-input v-model="config.hostname" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="提示符"><el-input v-model="config.prompt" class="mono" style="width: 120px" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="最大并发连接"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="空闲超时 (秒)"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="86400" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="WILL ECHO"><el-switch v-model="config.echoEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="WILL SGA"><el-switch v-model="config.sgaEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="请求 NAWS (窗口)"><el-switch v-model="config.requestNaws" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="请求 TTYPE (终端)"><el-switch v-model="config.requestTtype" /></el-form-item></el-col>
            </el-row>
            <el-form-item label="欢迎横幅 (Banner)">
              <el-input v-model="config.banner" type="textarea" :rows="2" class="mono" />
            </el-form-item>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置并保存</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
