<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = [
  { value: 'AUTH', label: 'AUTH (认证协商)' },
  { value: 'CONNECT', label: 'CONNECT (0x01 TCP 代理)' },
  { value: 'BIND', label: 'BIND (0x02 入站绑定)' },
  { value: 'UDP_ASSOCIATE', label: 'UDP_ASSOCIATE (0x03 UDP 中继)' },
]

const errorCodeOptions = [
  { value: '0x01', label: '0x01 通用服务器故障' },
  { value: '0x02', label: '0x02 规则集不允许连接' },
  { value: '0x03', label: '0x03 网络不可达' },
  { value: '0x04', label: '0x04 主机不可达' },
  { value: '0x05', label: '0x05 连接被拒绝' },
  { value: '0x06', label: '0x06 TTL 超时' },
  { value: '0x07', label: '0x07 不支持的命令' },
  { value: '0x08', label: '0x08 不支持的地址类型' },
]

const extraStats = computed(() => [
  { label: 'CONNECT', value: stats.connectCount ?? 0, tone: 'ok' },
  { label: 'BIND', value: stats.bindCount ?? 0 },
  { label: 'UDP ASSOC', value: stats.udpAssocCount ?? 0 },
  { label: '认证成功', value: stats.authOkCount ?? 0, tone: 'ok' },
  { label: '认证失败', value: stats.authFailCount ?? 0, tone: (stats.authFailCount ?? 0) > 0 ? 'err' : '' },
  { label: 'UDP 丢弃', value: stats.udpDropCount ?? 0, tone: (stats.udpDropCount ?? 0) > 0 ? 'warn' : '' },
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
    ElMessage.success('配置已保存并实时生效')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('治理与异常注入配置已保存并实时生效')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success('统计已清零')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success('已断开连接')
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
    ElMessage.success('已重新加载配置')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 SOCKS5 配置文件', '*.json')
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
      ElMessage.success('已另存为')
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success('已恢复默认')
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
    <el-tab-pane label="认证与会话" name="auth">
      <div class="section-card">
        <div class="section-title">
          <span>RFC 1928 / 1929 认证策略与账号（日志强制脱敏密码）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addUser">新增账号</el-button>
            <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveCfg">保存并应用</el-button>
          </div>
        </div>
        <el-form inline label-width="110px" style="margin-bottom: 6px">
          <el-form-item label="强制认证 (0x02)"><el-switch v-model="config.requireAuth" active-text="仅 RFC 1929" /></el-form-item>
          <el-form-item label="允许免认证"><el-switch v-model="config.allowNoAuth" :disabled="config.requireAuth" active-text="0x00" /></el-form-item>
          <el-form-item label="允许用户密码"><el-switch v-model="config.allowUserPass" active-text="0x02" /></el-form-item>
          <el-form-item label="允许回环目标"><el-switch v-model="config.allowLoopback" /></el-form-item>
          <el-form-item label="内置回显目标"><el-switch v-model="config.enableEchoTarget" active-text="TCP/UDP Echo" /></el-form-item>
        </el-form>
        <div v-if="echoTcpAddr || echoUdpAddr" class="muted mono" style="font-size: 11px; margin-bottom: 6px">
          内置回显地址：TCP={{ echoTcpAddr || '未启用' }} · UDP={{ echoUdpAddr || '未启用' }}
        </div>
        <el-table :data="config.users" border stripe size="small" max-height="160" empty-text="暂无 RFC 1929 账号">
          <el-table-column label="启用" width="58" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template>
          </el-table-column>
          <el-table-column label="用户名 (UNAME)" min-width="130">
            <template #default="{ row }"><el-input v-model="row.username" size="small" class="mono" placeholder="username" /></template>
          </el-table-column>
          <el-table-column label="密码 (PASSWD)" min-width="150">
            <template #default="{ row }"><el-input v-model="row.password" size="small" show-password class="mono" placeholder="password" /></template>
          </el-table-column>
          <el-table-column label="备注" min-width="140">
            <template #default="{ row }"><el-input v-model="row.note" size="small" placeholder="可选" /></template>
          </el-table-column>
          <el-table-column label="操作" width="60" align="center">
            <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="config.users.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>代理会话记录（{{ sessions.length }}）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
            <el-button size="small" @click="clearSessions">清空</el-button>
          </div>
        </div>
        <el-table :data="sessions" border stripe size="small" max-height="220" empty-text="暂无代理会话记录">
          <el-table-column prop="clientAddr" label="客户端" width="142" class-name="mono" />
          <el-table-column label="认证" width="110" class-name="mono">
            <template #default="{ row }">{{ row.username ? `${row.authMethod}:${row.username}` : (row.authMethod || '—') }}</template>
          </el-table-column>
          <el-table-column prop="cmd" label="CMD" width="110" align="center" class-name="mono" />
          <el-table-column prop="target" label="目标 / 入站对端" min-width="145" class-name="mono" />
          <el-table-column prop="bindAddr" label="BND 地址" min-width="140" class-name="mono" />
          <el-table-column label="RX/TX (B)" width="110" align="right" class-name="mono">
            <template #default="{ row }">{{ row.rxBytes }}/{{ row.txBytes }}</template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="80" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ row.status }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="error" label="说明 / 错误" min-width="130">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.error }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        identity-label="认证状态"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="目标地址或 IP (空=全部)"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>配置文件</span>
          <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (socks5-server.json)</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听、命令能力与规则集参数（RFC 1928 / RFC 1929）</div>
        <el-form inline label-width="115px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="允许 CONNECT"><el-switch v-model="config.enableConnect" /></el-form-item>
          <el-form-item label="允许 BIND"><el-switch v-model="config.enableBind" /></el-form-item>
          <el-form-item label="允许 UDP ASSOC"><el-switch v-model="config.enableUdp" /></el-form-item>
          <el-form-item label="拨号超时(ms)"><el-input-number v-model="config.dialTimeoutMs" :min="200" :max="60000" :step="500" style="width: 115px" /></el-form-item>
          <el-form-item label="BIND 超时(s)"><el-input-number v-model="config.bindTimeoutSec" :min="1" :max="600" style="width: 100px" /></el-form-item>
          <el-form-item label="空闲超时(s)"><el-input-number v-model="config.relayIdleTimeoutSec" :min="5" :max="3600" style="width: 105px" /></el-form-item>
          <el-form-item label="回显目标端口"><el-input-number v-model="config.echoPort" :min="0" :max="65535" :disabled="running" style="width: 105px" /><span class="muted" style="font-size: 11px; margin-left: 4px">0=随机</span></el-form-item>
        </el-form>
        <div style="margin-bottom: 8px">
          <div class="muted" style="font-size: 12px; margin-bottom: 4px">禁止访问目标黑名单（每行一个 IP 或域名子串，命中返回 REP=0x02 规则集不允许）</div>
          <el-input v-model="blockedHostsText" type="textarea" :rows="3" class="mono" placeholder="例如：example.com 或 10.0.0.1" />
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          已知边界：GSSAPI (0x01) 仅逐字段解析不协商接受；UDP 分片 (FRAG ≠ 0x00) 按 RFC 1928 §7 静默丢弃；不支持 SOCKS4/4a (0x04) 及 ICMP 转发。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
