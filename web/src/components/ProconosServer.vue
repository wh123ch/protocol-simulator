<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('info')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const history = ref([])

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
  infoQueries: 0,
  infoReplies: 0,
  unknownFrames: 0,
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
  port: 20547,
  transport: 'tcp',
  headerHex: '01 00 00 00 00 00 00 00 00 00 00',
  deviceInfo: {
    ladderLogicRuntime: 'ProConOS V3.0.1040 Oct 29 2002',
    plcType: 'ADAM5510KW 1.24 Build 005',
    projectName: '510-projec',
    bootProject: '510-project',
    sourceCode: 'Exist',
  },
  governance: defaultGovernance(),
})

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
])

const opOptions = computed(() => [
  { value: 'INFO_QUERY', label: tr('INFO_QUERY (0xCC 信息查询)', 'INFO_QUERY (0xCC Info Query)') },
])

const extraStats = computed(() => [
  { label: tr('信息查询 RX', 'Info Queries'), value: stats.infoQueries ?? 0 },
  { label: tr('信息应答 TX', 'Info Replies'), value: stats.infoReplies ?? 0, tone: 'ok' },
  { label: tr('未知帧', 'Unknown Frames'), value: stats.unknownFrames ?? 0, tone: (stats.unknownFrames ?? 0) > 0 ? 'warn' : '' },
])

const runtimeLen = computed(() => new TextEncoder().encode(String(config.deviceInfo.ladderLogicRuntime || '')).length)
const plcTypeLen = computed(() => new TextEncoder().encode(String(config.deviceInfo.plcType || '')).length)

const serverStateText = computed(() => (props.running ? mapStatus('监听中') : mapStatus('已停止')))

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
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 20547,
    transport: 'tcp',
    headerHex: String(config.headerHex || '').trim(),
    deviceInfo: {
      ladderLogicRuntime: String(config.deviceInfo.ladderLogicRuntime ?? ''),
      plcType: String(config.deviceInfo.plcType ?? ''),
      projectName: String(config.deviceInfo.projectName ?? ''),
      bootProject: String(config.deviceInfo.bootProject ?? ''),
      sourceCode: String(config.deviceInfo.sourceCode ?? ''),
    },
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.history)) history.value = p.history
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, deviceInfo, ...rest } = p.config
    Object.assign(config, rest)
    if (deviceInfo) Object.assign(config.deviceInfo, deviceInfo)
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

async function applyDeviceInfo() {
  try {
    applyData(await invoke('update_config', buildConfigPayload()), false)
    ElMessage.success(tr('设备信息响应字段已保存并实时生效', 'Device info response fields saved and applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并生效', 'Configuration saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与异常注入配置已保存', 'Governance & fault rules saved'))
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
    ElMessage.success(tr('已断开客户端连接', 'Client disconnected'))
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
    const p = await pickOpenFile(tr('选择 ProConOS 配置文件', 'Open ProConOS Config File'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('proconos-server.json', '*.json')
    if (p) {
      applyData(await invoke('save_config_file', { path: p, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Restored default config'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('proconos:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('设备信息响应', 'Device Info Response')" name="info">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 0; background: #eff6ff; border-color: #bfdbfe; font-size: 12px; color: #1e40af">
          {{ tr('已知边界：仅实现公开核实的 Digital Bond proconos-info.nse 握手与 5 字段设备信息查询子集（TCP 20547，请求帧 CC 01 00 0B 40 02 00 00 47 EE）。梯形图/工程下载、启停控制、在线调试及内存读写等专有命令未公开，本模拟器不予伪造；收到未知帧仅记录错误且不返回虚构应答。', 'Scope boundary: Implements only the publicly verified proconos-info.nse handshake & 5-field device info query subset (TCP 20547, request CC 01 00 0B 40 02 00 00 47 EE). Proprietary download, RUN/STOP, debug, and memory commands are not public and are NOT fabricated; unknown frames are logged without fabricated replies.') }}
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title">
            <span>{{ tr('可编辑响应字段（实时生效）', 'Editable Response Fields (Live Apply)') }}</span>
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ serverStateText }}</span>
              <span v-if="listenAddr" class="muted mono" style="font-size: 11px">{{ listenAddr }}</span>
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
              <el-button size="small" type="primary" :icon="DocumentChecked" @click="applyDeviceInfo">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
          </div>

          <el-form label-width="195px" size="small">
            <el-form-item :label="tr('Ladder Logic Runtime (偏移 12)', 'Ladder Logic Runtime (offset 12)')">
              <div style="display: flex; gap: 8px; width: 100%; align-items: center">
                <el-input v-model="config.deviceInfo.ladderLogicRuntime" class="mono" :maxlength="31" show-word-limit style="flex: 1" />
                <span class="muted mono" style="font-size: 11px; white-space: nowrap">{{ runtimeLen }}/31 B</span>
              </div>
            </el-form-item>
            <el-form-item :label="tr('PLC Type (偏移 44)', 'PLC Type (offset 44)')">
              <div style="display: flex; gap: 8px; width: 100%; align-items: center">
                <el-input v-model="config.deviceInfo.plcType" class="mono" :maxlength="32" show-word-limit style="flex: 1" />
                <span class="muted mono" style="font-size: 11px; white-space: nowrap">{{ plcTypeLen }}/32 B</span>
              </div>
            </el-form-item>
            <el-form-item :label="tr('Project Name (偏移 77)', 'Project Name (offset 77)')">
              <el-input v-model="config.deviceInfo.projectName" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('Boot Project (顺序 C 字符串)', 'Boot Project (sequential)')">
              <el-input v-model="config.deviceInfo.bootProject" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('Project Source Code (顺序)', 'Project Source Code (seq)')">
              <el-input v-model="config.deviceInfo.sourceCode" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('未定义头字节 [1..11] (HEX)', 'Header [1..11] (HEX, unspec)')">
              <el-input v-model="config.headerHex" class="mono" placeholder="01 00 00 00 00 00 00 00 00 00 00" />
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`查询与探测记录 (${history.length})`, `Query & Probe History (${history.length})`) }}</span>
            <span class="muted mono" style="font-size: 11px">Q={{ stats.infoQueries }} · R={{ stats.infoReplies }} · UNK={{ stats.unknownFrames }}</span>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无查询或探测报文', 'No queries or probes yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="58" align="center" class-name="mono" />
              <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
              <el-table-column prop="op" :label="tr('操作', 'Op')" width="108" class-name="mono" />
              <el-table-column prop="summary" :label="tr('摘要', 'Summary')" min-width="170" />
              <el-table-column prop="rawHex" label="HEX" min-width="180" class-name="mono" />
            </el-table>
          </div>
        </div>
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
        :identity-label="tr('通道', 'Channel')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :target-placeholder="tr('对端 IP (空=全部)', 'Peer IP (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0; font-size: 12px; color: var(--el-text-color-secondary)">
            {{ tr('说明：ProConOS 信息查询子集无波形数据仿真，也无已核实校验和或错误码字段。异常注入请使用“丢包 / 截断 / 断开 / 延时”或禁用 INFO_QUERY。', 'Note: The ProConOS info-query subset has no waveform simulation and no verified checksum or error-code field. Use drop / truncate / disconnect / delay or disable INFO_QUERY.') }}
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/proconos-server.json', 'Defaults to protocolSim/proconos-server.json') }}</span>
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
          <div class="section-title">{{ tr('监听参数', 'Listener Parameters') }}</div>
          <el-form inline label-width="112px">
            <el-form-item :label="tr('监听地址', 'Listen Host')">
              <el-input v-model="config.host" :disabled="running" class="mono" style="width: 145px" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px">
                <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" />
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
