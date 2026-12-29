<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Close } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('sessions')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const sessions = ref([])
const messages = ref([])
const conns = ref([])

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
  handshakeOK: 0,
  streamMsgs: 0,
  badPackets: 0,
  pingCount: 0,
  pathProbes: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 4433,
  transport: 'udp',
  alpn: 'protosim-quic',
  certDir: '',
  idleTimeoutMs: 30000,
  maxData: 16777216,
  maxStreamData: 4194304,
  maxStreamsBidi: 100,
  echoMode: 'echo',
  customReply: 'OK from ProtoSim QUIC Server',
  governance: defaultGovernance(),
})

const opOptions = [
  { value: 'INITIAL', label: 'INITIAL (新握手请求)' },
  { value: 'STREAM', label: 'STREAM (双向流业务)' },
]
const errorCodeOptions = [
  { value: '0x00', label: '0x00 NO_ERROR' },
  { value: '0x02', label: '0x02 CONNECTION_REFUSED' },
  { value: '0x0A', label: '0x0A PROTOCOL_VIOLATION' },
  { value: '0x0C', label: '0x0C APPLICATION_ERROR' },
]

const extraStats = computed(() => [
  { label: 'TLS 1.3 握手成功', value: stats.handshakeOK ?? 0, tone: 'ok' },
  { label: '流消息数', value: stats.streamMsgs ?? 0, tone: 'ok' },
  { label: 'PING', value: stats.pingCount ?? 0 },
  { label: 'PATH_CHALLENGE', value: stats.pathProbes ?? 0 },
  { label: '异常/畸形包', value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 4433,
    idleTimeoutMs: Number(config.idleTimeoutMs) || 30000,
    maxData: Number(config.maxData) || 16777216,
    maxStreamData: Number(config.maxStreamData) || 4194304,
    maxStreamsBidi: Number(config.maxStreamsBidi) || 100,
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
      simRules: [],
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.messages)) messages.value = p.messages
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 QUIC 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('quic-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }
async function closeSession(id) {
  try {
    applyData(await invoke('close_session', { id }), false)
    ElMessage.success(`已关闭会话 ${id}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function stateTag(st) {
  return { '已建立': 'success', '握手中': 'warning', '已关闭': 'info' }[st] || 'info'
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('quic:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => { if (props.running) loadSnapshot(false) }, 1500)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="会话与流消息" name="sessions">
      <div class="section-card">
        <div class="section-title">
          <span>活跃 QUIC 会话（{{ sessions.length }}）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
        </div>
        <el-table :data="sessions" border stripe size="small" max-height="195" empty-text="暂无活跃 QUIC 会话">
          <el-table-column prop="id" label="会话ID" width="88" class-name="mono" />
          <el-table-column prop="peer" label="对端地址" width="150" class-name="mono" />
          <el-table-column prop="state" label="状态" width="76" align="center">
            <template #default="{ row }"><el-tag :type="stateTag(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="alpn" label="ALPN" width="110" class-name="mono" />
          <el-table-column prop="cipherSuite" label="密码套件" min-width="180" class-name="mono" />
          <el-table-column label="DCID / SCID" min-width="180" class-name="mono">
            <template #default="{ row }">{{ row.localCid }} / {{ row.peerCid }}</template>
          </el-table-column>
          <el-table-column label="RTT(ms)" width="80" align="right" class-name="mono">
            <template #default="{ row }">{{ row.rttMs ? row.rttMs.toFixed(2) : '-' }}</template>
          </el-table-column>
          <el-table-column prop="streamCount" label="流数" width="60" align="right" class-name="mono" />
          <el-table-column label="操作" width="72" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Close" @click="closeSession(row.id)">断开</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>最近双向流消息（{{ messages.length }}）</span></div>
        <el-table :data="messages" border stripe size="small" max-height="195" empty-text="暂无流消息记录">
          <el-table-column prop="direction" label="方向" width="68" align="center">
            <template #default="{ row }">
              <el-tag :type="row.direction === 'IN' ? 'primary' : 'success'" size="small">{{ row.direction }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="peer" label="对端" width="146" class-name="mono" />
          <el-table-column prop="streamId" label="Stream ID" width="90" align="right" class-name="mono" />
          <el-table-column prop="size" label="大小(B)" width="86" align="right" class-name="mono" />
          <el-table-column prop="preview" label="载荷预览" min-width="220" class-name="mono">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.preview }}</span></template>
          </el-table-column>
          <el-table-column prop="time" label="时间" width="84" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="ALPN / 密码套件"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="Stream ID / IP 或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (quic-server.json)</span></div>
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
        <div class="section-title">监听、TLS 1.3 与传输参数（RFC 9000 / 9001 / 9002）</div>
        <el-form inline label-width="115px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" /></el-form-item>
          <el-form-item label="ALPN"><el-input v-model="config.alpn" :disabled="running" class="mono" style="width: 180px" placeholder="protosim-quic,h3,hq-29" /></el-form-item>
          <el-form-item label="空闲超时(ms)"><el-input-number v-model="config.idleTimeoutMs" :min="1000" :max="600000" :step="1000" style="width: 120px" /></el-form-item>
          <el-form-item label="应答模式">
            <el-select v-model="config.echoMode" style="width: 140px">
              <el-option value="echo" label="原样回显 (echo)" />
              <el-option value="json" label="JSON 摘要 (json)" />
              <el-option value="custom" label="自定义文本" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.echoMode === 'custom'" label="自定义应答">
            <el-input v-model="config.customReply" style="width: 260px" />
          </el-form-item>
          <el-form-item label="max_data"><el-input-number v-model="config.maxData" :min="65536" :step="65536" style="width: 140px" /></el-form-item>
          <el-form-item label="max_stream_data"><el-input-number v-model="config.maxStreamData" :min="16384" :step="16384" style="width: 140px" /></el-form-item>
          <el-form-item label="max_streams_bidi"><el-input-number v-model="config.maxStreamsBidi" :min="1" :max="10000" style="width: 110px" /></el-form-item>
          <el-form-item label="证书目录"><el-input v-model="config.certDir" :disabled="running" class="mono" style="width: 280px" placeholder="自动生成于 protocolSim/quic-certs/" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 6px">当前证书：{{ certPath }}</div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          使用 Go 1.25 标准库 `crypto/tls.QUICServer` 驱动真实 TLS 1.3 握手（自动签发/复用 ECDSA P-256 自签名证书），支持 AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305；边界说明：暂不含 0-RTT、HTTP/3 QPACK、多路径迁移及 ECN 标记。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
