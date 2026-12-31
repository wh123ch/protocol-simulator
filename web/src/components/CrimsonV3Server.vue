<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Check, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('identity')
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
  mfrQueries: 0,
  modelQueries: 0,
  unknownQueries: 0,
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
  port: 789,
  transport: 'tcp',
  manufacturer: 'Red Lion Controls',
  model: 'G310C2',
  maxFrameBytes: 4096,
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'FINGERPRINT_MFR', label: tr('FINGERPRINT_MFR (厂商探测)', 'FINGERPRINT_MFR (Manufacturer)') },
  { value: 'FINGERPRINT_MODEL', label: tr('FINGERPRINT_MODEL (型号探测)', 'FINGERPRINT_MODEL (Model)') },
  { value: 'UNKNOWN', label: tr('UNKNOWN (未公开/未知命令)', 'UNKNOWN (Undocumented)') },
])

const extraStats = computed(() => [
  { label: tr('厂商查询', 'MFR Queries'), value: stats.mfrQueries ?? 0, tone: 'ok' },
  { label: tr('型号查询', 'Model Queries'), value: stats.modelQueries ?? 0, tone: 'ok' },
  { label: tr('未公开/未知', 'Unknown Cmds'), value: stats.unknownQueries ?? 0, tone: (stats.unknownQueries ?? 0) > 0 ? 'warn' : '' },
])

const runStateLabel = computed(() => mapStatus(props.running ? '监听中' : '已停止'))

function formatExpectedHex(prefixBytes, text) {
  const clean = String(text || '').replaceAll('\0', '')
  const enc = new TextEncoder().encode(clean)
  const payloadLen = 4 + enc.length + 1
  const out = new Uint8Array(2 + payloadLen)
  out[0] = (payloadLen >> 8) & 0xff
  out[1] = payloadLen & 0xff
  out.set(prefixBytes, 2)
  out.set(enc, 6)
  out[out.length - 1] = 0x00
  return Array.from(out).map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join(' ')
}

const previewMfrHex = computed(() => formatExpectedHex([0x01, 0x2b, 0x1b, 0x00], config.manufacturer))
const previewModelHex = computed(() => formatExpectedHex([0x01, 0x2a, 0x1a, 0x00], config.model))

function kindLabel(kind) {
  if (kind === 'manufacturer') return tr('厂商', 'Manufacturer')
  if (kind === 'model') return tr('型号', 'Model')
  return tr('未知', 'Unknown')
}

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
    port: Number(config.port) || 789,
    transport: 'tcp',
    manufacturer: String(config.manufacturer || '').trim() || 'Red Lion Controls',
    model: String(config.model || '').trim() || 'G310C2',
    maxFrameBytes: Number(config.maxFrameBytes) || 4096,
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
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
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

async function applyIdentity() {
  try {
    applyData(await invoke('update_identity', {
      manufacturer: String(config.manufacturer || '').trim(),
      model: String(config.model || '').trim(),
    }), false)
    ElMessage.success(tr('已更新模拟 HMI 标识（下次探测生效）', 'HMI identity updated (effective on next probe)'))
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
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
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
    const p = await pickOpenFile(tr('选择 Crimson V3 配置文件', 'Open Crimson V3 Config File'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('crimson-v3-server.json', '*.json')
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
  unsubs.push(onEvent('crimson-v3:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('指纹标识与记录', 'Identity & Records')" name="identity">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <el-alert
          type="info"
          :closable="false"
          show-icon
          :title="tr(
            '协议边界说明：本模拟器仅实现 cr3-fingerprint.nse 已公开核实的设备指纹应答子集（TCP 789：00 04 01 2B 1B 00 厂商查询与 00 04 01 2A 1A 00 型号查询）。HMI 工程文件同步、画面下载、内部标签读写等未公开专有命令均不伪造应答。',
            'Scope Notice: This simulator implements only the publicly verified cr3-fingerprint.nse fingerprint subset on TCP 789 (00 04 01 2B 1B 00 Manufacturer & 00 04 01 2A 1A 00 Model). Undocumented proprietary commands (project sync, screen download, tag R/W) are NOT fabricated.'
          )"
        />

        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title">
            <span>{{ tr('模拟 HMI 已核实指纹字段（实时生效）', 'Simulated HMI Verified Fingerprint Fields (Live)') }}</span>
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ runStateLabel }}</span>
              <span v-if="listenAddr" class="muted mono" style="font-size: 11px">{{ listenAddr }}</span>
              <el-button size="small" type="primary" :icon="Check" @click="applyIdentity">{{ tr('应用标识', 'Apply Identity') }}</el-button>
            </div>
          </div>
          <el-form inline label-width="136px">
            <el-form-item :label="tr('厂商 (Manufacturer)', 'Manufacturer')">
              <el-input v-model="config.manufacturer" class="mono" style="width: 240px" placeholder="Red Lion Controls" />
            </el-form-item>
            <el-form-item :label="tr('型号 (Model)', 'Model')">
              <el-input v-model="config.model" class="mono" style="width: 200px" placeholder="G310C2" />
            </el-form-item>
          </el-form>
          <div style="display: flex; flex-direction: column; gap: 4px; padding-top: 6px; border-top: 1px dashed var(--border); font-size: 11px">
            <div class="muted mono">
              <span>{{ tr('预期厂商应答 HEX (兼容 2B BE 长度 + 4B 回显头 + ASCII + 0x00): ', 'Expected MFR Reply HEX (2B BE len + 4B echo hdr + ASCII + 0x00): ') }}</span>
              <span style="color: var(--el-text-color-primary)">{{ previewMfrHex }}</span>
            </div>
            <div class="muted mono">
              <span>{{ tr('预期型号应答 HEX (兼容 2B BE 长度 + 4B 回显头 + ASCII + 0x00): ', 'Expected Model Reply HEX (2B BE len + 4B echo hdr + ASCII + 0x00): ') }}</span>
              <span style="color: var(--el-text-color-primary)">{{ previewModelHex }}</span>
            </div>
          </div>
        </div>

        <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`探测请求历史 (${history.length})`, `Probe History (${history.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="resetStats">{{ tr('清空统计与记录', 'Clear Stats & Logs') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无探测请求记录', 'No probe requests yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column :label="tr('类型', 'Kind')" width="98" align="center">
                <template #default="{ row }">{{ kindLabel(row.kind) }}</template>
              </el-table-column>
              <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
              <el-table-column prop="requestHex" :label="tr('请求 HEX', 'Request HEX')" min-width="150" class-name="mono" />
              <el-table-column prop="responseHex" :label="tr('应答 HEX', 'Response HEX')" min-width="180" class-name="mono" />
              <el-table-column prop="value" :label="tr('返回值', 'Value')" min-width="130" class-name="mono" />
              <el-table-column :label="tr('状态', 'Status')" width="78" align="center">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.ok ? 'success' : 'warning'">{{ mapStatus(row.ok ? '正常' : '异常') }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="error" :label="tr('备注/错误', 'Note / Error')" min-width="160" />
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
        :identity-label="tr('最近操作', 'Last Op')"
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
          <div class="section-card" style="margin-bottom: 0; font-size: 12px">
            <span class="muted">
              {{ tr(
                '说明：cr3-fingerprint.nse 未定义校验和与协议错误码，且本协议为静态指纹子集（无波形仿真）。仅支持 丢包 (drop)、截断 (truncate，发后关连接)、断开 (disconnect) 与 延时 (delay)；误选 corrupt_checksum / error_code 时不会伪造报文内容。',
                'Note: cr3-fingerprint.nse defines no checksum or error-code frame, and this static fingerprint subset has no waveform simulation. Only drop, truncate (closes socket after partial send), disconnect, and delay apply; corrupt_checksum / error_code are intentionally skipped without fabrication.'
              ) }}
            </span>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/crimson-v3-server.json', 'Defaults to protocolSim/crimson-v3-server.json') }}</span>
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
          <div class="section-title">{{ tr('监听参数与设备指纹配置', 'Listener & Fingerprint Config') }}</div>
          <el-form inline label-width="142px">
            <el-form-item :label="tr('监听地址', 'Listen Host')">
              <el-input v-model="config.host" :disabled="running" class="mono" style="width: 145px" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 88px">
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('端口', 'Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" />
            </el-form-item>
            <el-form-item :label="tr('最大帧字节', 'Max Frame Bytes')">
              <el-input-number v-model="config.maxFrameBytes" :min="64" :max="65535" style="width: 115px" />
            </el-form-item>
            <el-form-item :label="tr('厂商 (Manufacturer)', 'Manufacturer')">
              <el-input v-model="config.manufacturer" class="mono" style="width: 240px" />
            </el-form-item>
            <el-form-item :label="tr('型号 (Model)', 'Model')">
              <el-input v-model="config.model" class="mono" style="width: 200px" />
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
