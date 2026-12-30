<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('auth')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const echoTcpAddr = ref('')
const echoUdpAddr = ref('')
const conns = ref([])
const sessions = ref([])
const blockedHostsText = ref('')

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  connectCount: 0,
  bindCount: 0,
  udpAssocCount: 0,
  authOkCount: 0,
  authFailCount: 0,
  udpDropCount: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 1080,
  transport: 'tcp',
  requireAuth: false,
  allowNoAuth: true,
  allowUserPass: true,
  users: [{ username: 'admin', password: 'admin123', enabled: true, note: '示例 RFC 1929 账号' }],
  enableConnect: true,
  enableBind: true,
  enableUdp: true,
  allowLoopback: true,
  blockedHosts: [],
  dialTimeoutMs: 5000,
  bindTimeoutSec: 30,
  relayIdleTimeoutSec: 120,
  enableEchoTarget: false,
  echoPort: 0,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'AUTH', label: tr('AUTH (认证协商)', 'AUTH (Negotiation)') },
  { value: 'CONNECT', label: tr('CONNECT (0x01 TCP 代理)', 'CONNECT (0x01 TCP Proxy)') },
  { value: 'BIND', label: tr('BIND (0x02 入站绑定)', 'BIND (0x02 Inbound Bind)') },
  { value: 'UDP_ASSOCIATE', label: tr('UDP_ASSOCIATE (0x03 UDP 中继)', 'UDP_ASSOCIATE (0x03 UDP Relay)') },
])

const errorCodeOptions = computed(() => [
  { value: '0x01', label: tr('0x01 通用服务器故障', '0x01 General Server Failure') },
  { value: '0x02', label: tr('0x02 规则集不允许连接', '0x02 Connection Not Allowed by Ruleset') },
  { value: '0x03', label: tr('0x03 网络不可达', '0x03 Network Unreachable') },
  { value: '0x04', label: tr('0x04 主机不可达', '0x04 Host Unreachable') },
  { value: '0x05', label: tr('0x05 连接被拒绝', '0x05 Connection Refused') },
  { value: '0x06', label: tr('0x06 TTL 超时', '0x06 TTL Expired') },
  { value: '0x07', label: tr('0x07 不支持的命令', '0x07 Command Not Supported') },
  { value: '0x08', label: tr('0x08 不支持的地址类型', '0x08 Address Type Not Supported') },
])

const extraStats = computed(() => [
  { label: 'CONNECT', value: stats.connectCount ?? 0, tone: 'ok' },
  { label: 'BIND', value: stats.bindCount ?? 0 },
  { label: 'UDP ASSOC', value: stats.udpAssocCount ?? 0 },
  { label: tr('认证成功', 'Auth OK'), value: stats.authOkCount ?? 0, tone: 'ok' },
  { label: tr('认证失败', 'Auth Fail'), value: stats.authFailCount ?? 0, tone: (stats.authFailCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('UDP 丢弃', 'UDP Drops'), value: stats.udpDropCount ?? 0, tone: (stats.udpDropCount ?? 0) > 0 ? 'warn' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const lines = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: lines,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  const blocked = String(blockedHostsText.value || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 1080,
    transport: 'tcp',
    requireAuth: Boolean(config.requireAuth),
    allowNoAuth: Boolean(config.allowNoAuth),
    allowUserPass: Boolean(config.allowUserPass),
    users: (config.users || [])
      .filter((u) => String(u.username || '').trim() !== '')
      .map((u) => ({
        username: String(u.username || '').trim(),
        password: String(u.password || ''),
        enabled: Boolean(u.enabled),
        note: String(u.note || ''),
      })),
    enableConnect: Boolean(config.enableConnect),
    enableBind: Boolean(config.enableBind),
    enableUdp: Boolean(config.enableUdp),
    allowLoopback: Boolean(config.allowLoopback),
    blockedHosts: blocked,
    dialTimeoutMs: Number(config.dialTimeoutMs) || 5000,
    bindTimeoutSec: Number(config.bindTimeoutSec) || 30,
    relayIdleTimeoutSec: Number(config.relayIdleTimeoutSec) || 120,
    enableEchoTarget: Boolean(config.enableEchoTarget),
    echoPort: Number(config.echoPort) || 0,
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.echoTcpAddr !== undefined) echoTcpAddr.value = p.echoTcpAddr
  if (p.echoUdpAddr !== undefined) echoUdpAddr.value = p.echoUdpAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, blockedHosts, ...rest } = p.config
    Object.assign(config, rest)
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    config.blockedHosts = Array.isArray(blockedHosts) ? [...blockedHosts] : []
    blockedHostsText.value = config.blockedHosts.join('\n')
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与异常注入配置已保存并实时生效', 'Governance & fault injection config saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(tr('已断开连接', 'Connection closed'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearSessions() {
  try {
    applyData(await invoke('clear_sessions'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 SOCKS5 配置文件', 'Select SOCKS5 Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('socks5-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addUser() {
  config.users.push({ username: '', password: '', enabled: true, note: '' })
}

function statusTag(st) {
  return { '完成': 'success', '中继中': 'success', '已认证': 'primary', '等待入站': 'warning', '协商中': 'info', '拒绝': 'danger', '失败': 'danger' }[st] || 'info'
}

function statusLabel(st) {
  const m = {
    '完成': tr('完成', 'Done'),
    '中继中': tr('中继中', 'Relaying'),
    '已认证': tr('已认证', 'Authenticated'),
    '等待入站': tr('等待入站', 'Awaiting Peer'),
    '协商中': tr('协商中', 'Negotiating'),
    '拒绝': tr('拒绝', 'Rejected'),
    '失败': tr('失败', 'Failed'),
  }
  return m[st] || mapStatus(st)
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('socks5:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('认证与会话', 'Auth & Sessions')" name="auth">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('RFC 1928 / 1929 认证策略与账号（日志强制脱敏密码）', 'RFC 1928 / 1929 Auth Policy & Accounts (passwords masked in logs)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
            <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
        </div>
        <el-form inline label-width="148px" style="margin-bottom: 6px">
          <el-form-item :label="tr('强制认证 (0x02)', 'Require Auth (0x02)')"><el-switch v-model="config.requireAuth" :active-text="tr('仅 RFC 1929', 'RFC 1929 only')" /></el-form-item>
          <el-form-item :label="tr('允许免认证', 'Allow No-Auth')"><el-switch v-model="config.allowNoAuth" :disabled="config.requireAuth" active-text="0x00" /></el-form-item>
          <el-form-item :label="tr('允许用户密码', 'Allow User/Pass')"><el-switch v-model="config.allowUserPass" active-text="0x02" /></el-form-item>
          <el-form-item :label="tr('允许回环目标', 'Allow Loopback')"><el-switch v-model="config.allowLoopback" /></el-form-item>
          <el-form-item :label="tr('内置回显目标', 'Built-in Echo')"><el-switch v-model="config.enableEchoTarget" active-text="TCP/UDP Echo" /></el-form-item>
        </el-form>
        <div v-if="echoTcpAddr || echoUdpAddr" class="muted mono" style="font-size: 11px; margin-bottom: 6px">
          {{ tr('内置回显地址：', 'Built-in Echo: ') }}TCP={{ echoTcpAddr || tr('未启用', 'off') }} · UDP={{ echoUdpAddr || tr('未启用', 'off') }}
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="160" :empty-text="tr('暂无 RFC 1929 账号', 'No RFC 1929 accounts')">
          <el-table-column :label="tr('启用', 'On')" width="58" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
          </el-table-column>
          <el-table-column :label="tr('用户名 (UNAME)', 'Username (UNAME)')" min-width="130">
            <template #default="{ row }"><el-input v-model="row.username" size="small" class="mono" placeholder="username" /></template>
          </el-table-column>
          <el-table-column :label="tr('密码 (PASSWD)', 'Password (PASSWD)')" min-width="150">
            <template #default="{ row }"><el-input v-model="row.password" size="small" show-password class="mono" placeholder="password" /></template>
          </el-table-column>
          <el-table-column :label="tr('备注', 'Note')" min-width="140">
            <template #default="{ row }"><el-input v-model="row.note" size="small" :placeholder="tr('可选', 'Optional')" /></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Act')" width="60" align="center">
            <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="config.users.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr(`代理会话记录（${sessions.length}）`, `Proxy Sessions (${sessions.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" @click="clearSessions">{{ tr('清空', 'Clear') }}</el-button>
          </div>
        </div>
        <el-table :data="sessions" border stripe size="small" max-height="220" :empty-text="tr('暂无代理会话记录', 'No proxy sessions')">
          <el-table-column prop="clientAddr" :label="tr('客户端', 'Client')" width="142" class-name="mono" />
          <el-table-column :label="tr('认证', 'Auth')" width="110" class-name="mono">
            <template #default="{ row }">{{ row.username ? `${row.authMethod}:${row.username}` : (row.authMethod || '—') }}</template>
          </el-table-column>
          <el-table-column prop="cmd" label="CMD" width="110" align="center" class-name="mono" />
          <el-table-column prop="target" :label="tr('目标 / 入站对端', 'Target / Peer')" min-width="145" class-name="mono" />
          <el-table-column prop="bindAddr" :label="tr('BND 地址', 'BND Addr')" min-width="140" class-name="mono" />
          <el-table-column label="RX/TX (B)" width="110" align="right" class-name="mono">
            <template #default="{ row }">{{ row.rxBytes }}/{{ row.txBytes }}</template>
          </el-table-column>
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="108" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="error" :label="tr('说明 / 错误', 'Note / Error')" min-width="130">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.error }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('认证状态', 'Auth Status')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('目标地址或 IP (空=全部)', 'Target host/IP (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (socks5-server.json)', 'Defaults to protocolSim/socks5-server.json next to executable') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('监听、命令能力与规则集参数（RFC 1928 / RFC 1929）', 'Listen, Commands & Ruleset (RFC 1928 / RFC 1929)') }}</div>
        <el-form inline label-width="145px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('允许 CONNECT', 'Allow CONNECT')"><el-switch v-model="config.enableConnect" /></el-form-item>
          <el-form-item :label="tr('允许 BIND', 'Allow BIND')"><el-switch v-model="config.enableBind" /></el-form-item>
          <el-form-item :label="tr('允许 UDP ASSOC', 'Allow UDP ASSOC')"><el-switch v-model="config.enableUdp" /></el-form-item>
          <el-form-item :label="tr('拨号超时(ms)', 'Dial Timeout (ms)')"><el-input-number v-model="config.dialTimeoutMs" :min="200" :max="60000" :step="500" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('BIND 超时(s)', 'BIND Timeout (s)')"><el-input-number v-model="config.bindTimeoutSec" :min="1" :max="600" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.relayIdleTimeoutSec" :min="5" :max="3600" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('回显目标端口', 'Echo Target Port')"><el-input-number v-model="config.echoPort" :min="0" :max="65535" :disabled="running" style="width: 105px" /><span class="muted" style="font-size: 11px; margin-left: 4px">{{ tr('0=随机', '0=random') }}</span></el-form-item>
        </el-form>
        <div style="margin-bottom: 8px">
          <div class="muted" style="font-size: 12px; margin-bottom: 4px">{{ tr('禁止访问目标黑名单（每行一个 IP 或域名子串，命中返回 REP=0x02 规则集不允许）', 'Blocked target blacklist (one IP or domain substring per line; returns REP=0x02 not allowed)') }}</div>
          <el-input v-model="blockedHostsText" type="textarea" :rows="3" class="mono" :placeholder="tr('例如：example.com 或 10.0.0.1', 'e.g. example.com or 10.0.0.1')" />
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('已知边界：GSSAPI (0x01) 仅逐字段解析不协商接受；UDP 分片 (FRAG ≠ 0x00) 按 RFC 1928 §7 静默丢弃；不支持 SOCKS4/4a (0x04) 及 ICMP 转发。', 'Boundaries: GSSAPI (0x01) is parsed only and not negotiated; UDP fragments (FRAG ≠ 0x00) are silently dropped per RFC 1928 §7; SOCKS4/4a (0x04) and ICMP forwarding are not supported.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
