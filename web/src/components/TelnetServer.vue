<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Refresh, Download, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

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
    ElMessage.error(tr(`加载 Telnet 服务端状态失败: ${formatError(e)}`, `Failed to load Telnet server status: ${formatError(e)}`))
  }
}

async function onBroadcast() {
  if (!broadcastMsg.value.trim()) return
  try {
    const res = await invoke('broadcast', { message: broadcastMsg.value })
    ElMessage.success(tr(`已向 ${res?.sent ?? 0} 个会话广播消息`, `Broadcast sent to ${res?.sent ?? 0} session(s)`))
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
    ElMessage.success(tr('配置已应用并保存至 telnet-server.json', 'Configuration applied and saved to telnet-server.json'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已保存配置: ${configPath.value}`, `Configuration saved: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success(tr('已重新加载配置文件', 'Configuration file reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile(tr('打开 Telnet 服务端配置文件', 'Open Telnet Server Configuration File'), '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    ElMessage.success(tr(`已切换配置: ${p}`, `Switched configuration: ${p}`))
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
    ElMessage.success(tr(`已另存为: ${p}`, `Saved as: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success(tr('已恢复默认配置文件', 'Restored default configuration file'))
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
    <el-tab-pane :label="`${tr('连接与会话', 'Connections & Sessions')} (${conns.length})`" name="conns">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('活跃会话', 'Active Sessions') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('已登录', 'Logged In') }}</div><div class="stat-val ok">{{ stats.loggedInConns }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('执行命令', 'Commands') }}</div><div class="stat-val">{{ stats.totalCommands }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('IAC 协商', 'IAC Negs') }}</div><div class="stat-val">{{ stats.totalNegs }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('发送流量', 'Bytes Sent') }}</div><div class="stat-val">{{ formatBytes(stats.bytesSent) }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('接收流量', 'Bytes Recv') }}</div><div class="stat-val">{{ formatBytes(stats.bytesRecv) }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('拒绝连接', 'Rejected') }}</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
        </div>
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group" style="flex: 1">
            <span class="muted">{{ tr('系统广播:', 'Broadcast:') }}</span>
            <el-input v-model="broadcastMsg" class="mono" style="flex: 1; max-width: 440px" :placeholder="tr('向所有在线 Telnet 客户端推送消息', 'Push message to all connected Telnet clients')" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onBroadcast">{{ tr('广播', 'Broadcast') }}</el-button>
          </div>
          <span v-if="listenAddr" class="muted mono">{{ tr('当前监听:', 'Listening:') }} {{ listenAddr }}</span>
        </div>
        <div class="table-scroll">
          <el-table :data="conns" height="100%" border stripe size="small" :empty-text="tr('暂无 Telnet 客户端连接', 'No Telnet client connections')">
            <el-table-column prop="id" label="ID" width="54" align="center" class-name="mono" />
            <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Addr')" min-width="145" class-name="mono" />
            <el-table-column :label="tr('用户', 'User')" width="96" class-name="mono"><template #default="{ row }">{{ row.username || '-' }}</template></el-table-column>
            <el-table-column :label="tr('认证', 'Auth')" width="106" align="center">
              <template #default="{ row }"><el-tag size="small" :type="row.loggedIn ? 'success' : 'info'">{{ row.loggedIn ? tr('已登录', 'Logged In') : tr('待认证', 'Pending') }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('终端 (TTYPE)', 'Terminal (TTYPE)')" width="132" class-name="mono"><template #default="{ row }">{{ row.termType || '-' }}</template></el-table-column>
            <el-table-column :label="tr('窗口 (NAWS)', 'Window (NAWS)')" width="112" align="center" class-name="mono">
              <template #default="{ row }">{{ row.cols ? `${row.cols}×${row.rows}` : '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('选项', 'Opts')" width="92" align="center" class-name="mono">
              <template #default="{ row }">{{ `${row.echo ? 'E' : '-'}/${row.sga ? 'S' : '-'}` }}</template>
            </el-table-column>
            <el-table-column prop="commands" :label="tr('命令', 'Cmds')" width="68" align="right" class-name="mono" />
            <el-table-column :label="tr('发/收', 'TX / RX')" width="124" align="right" class-name="mono">
              <template #default="{ row }">{{ formatBytes(row.bytesSent) }}/{{ formatBytes(row.bytesRecv) }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
              <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Custom Command Rules -->
    <el-tab-pane :label="`${tr('模拟命令规则', 'Command Rules')} (${config.commands.length})`" name="commands">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted" style="font-size: 12px">{{ tr('安全模拟 Shell：绝不调用宿主机系统命令；自定义规则优先于内置命令（help/show/whoami/ping/echo 等）。', 'Sandboxed mock shell: never executes host OS commands; custom rules take priority over built-ins (help/show/whoami/ping/echo, etc.).') }}</span>
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addCmdRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
            <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">{{ tr('应用并保存', 'Apply & Save') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.commands" height="100%" border stripe size="small" :empty-text="tr('暂无自定义命令规则', 'No custom command rules')">
            <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column :label="tr('命令触发词', 'Command Trigger')" width="170"><template #default="{ row }"><el-input v-model="row.command" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('匹配', 'Match')" width="106">
              <template #default="{ row }">
                <el-select v-model="row.matchMode" style="width: 100%">
                  <el-option value="exact" :label="tr('精确', 'Exact')" />
                  <el-option value="prefix" :label="tr('前缀', 'Prefix')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('返回内容 (支持多行)', 'Response (multiline)')" min-width="260">
              <template #default="{ row }"><el-input v-model="row.response" type="textarea" :rows="2" class="mono" /></template>
            </el-table-column>
            <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.commands.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Accounts -->
    <el-tab-pane :label="`${tr('登录账号', 'Accounts')} (${config.users.length})`" name="users">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <el-switch v-model="config.requireAuth" :active-text="tr('要求 login:/Password: 认证', 'Require login:/Password: auth')" :inactive-text="tr('免密直接进入提示符', 'Direct prompt (no auth)')" />
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
            <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">{{ tr('应用并保存', 'Apply & Save') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.users" height="100%" border stripe size="small" :empty-text="tr('暂无登录账号', 'No accounts configured')">
            <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
            <el-table-column :label="tr('用户名', 'Username')" width="160"><template #default="{ row }"><el-input v-model="row.username" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('密码', 'Password')" width="180"><template #default="{ row }"><el-input v-model="row.password" show-password class="mono" /></template></el-table-column>
            <el-table-column :label="tr('角色', 'Role')" width="130">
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
        <div class="muted" style="font-size: 11px">{{ tr('提示：密码输入期间自动抑制回显，且报文日志中已脱敏为', 'Note: Echo is suppressed during password entry, and packet logs mask it as') }} <span class="mono">******</span>.</div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Service Config -->
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (telnet-server.json)，启动不存在自动生成', 'Defaults to protocolSim/telnet-server.json next to executable (auto-created on startup)') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open...') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('监听、选项协商与安全参数', 'Listener, Option Negotiation & Security') }}</div>
          <el-form label-width="180px" style="max-width: 860px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('设备主机名', 'Hostname')"><el-input v-model="config.hostname" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('提示符', 'Prompt')"><el-input v-model="config.prompt" class="mono" style="width: 120px" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('最大并发连接', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('空闲超时 (秒)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="86400" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="WILL ECHO"><el-switch v-model="config.echoEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="WILL SGA"><el-switch v-model="config.sgaEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('请求 NAWS (窗口)', 'Request NAWS')"><el-switch v-model="config.requestNaws" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('请求 TTYPE (终端)', 'Request TTYPE')"><el-switch v-model="config.requestTtype" /></el-form-item></el-col>
            </el-row>
            <el-form-item :label="tr('欢迎横幅 (Banner)', 'Welcome Banner')">
              <el-input v-model="config.banner" type="textarea" :rows="2" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单', 'Enable Whitelist')" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
