<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('identity')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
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
  init1Count: 0,
  init2Count: 0,
  infoQueryCount: 0,
  unknownCmdCount: 0,
  lastSessionId: 0,
  lastClientName: '',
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
  port: 1962,
  transport: 'tcp',
  identity: {
    plcType: 'ILC 330 ETH',
    modelNumber: '2737193',
    firmwareVersion: '3.95T',
    firmwareDate: 'Mar  2 2012',
    firmwareTime: '09:39:02',
  },
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'INIT1', label: tr('INIT1 (0x01 0x01 初始化 1)', 'INIT1 (0x01 0x01 Handshake 1)') },
  { value: 'INIT2', label: tr('INIT2 (0x01 0x05 初始化 2)', 'INIT2 (0x01 0x05 Handshake 2)') },
  { value: 'INFO_REQ', label: tr('INFO_REQ (0x01 0x06 设备信息查询)', 'INFO_REQ (0x01 0x06 Info Query)') },
])

const extraStats = computed(() => [
  { label: 'Init1 RX', value: stats.init1Count ?? 0 },
  { label: 'Init2 RX', value: stats.init2Count ?? 0 },
  { label: 'InfoQuery RX', value: stats.infoQueryCount ?? 0, tone: 'ok' },
  { label: tr('未公开命令', 'Undoc Cmds'), value: stats.unknownCmdCount ?? 0, tone: stats.unknownCmdCount > 0 ? 'warn' : '' },
  { label: tr('最近 SID', 'Last SID'), value: stats.lastSessionId ? `0x${Number(stats.lastSessionId).toString(16).toUpperCase().padStart(2, '0')}` : '—' },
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
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 1962,
    transport: 'tcp',
    identity: {
      plcType: String(config.identity.plcType || '').trim(),
      modelNumber: String(config.identity.modelNumber || '').trim(),
      firmwareVersion: String(config.identity.firmwareVersion || '').trim(),
      firmwareDate: String(config.identity.firmwareDate || '').trim(),
      firmwareTime: String(config.identity.firmwareTime || '').trim(),
    },
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, identity, ...rest } = p.config
    Object.assign(config, rest)
    if (identity) Object.assign(config.identity, identity)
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
    const res = await invoke('update_identity', { ...config.identity })
    applyData(res, false)
    ElMessage.success(tr('模拟 PLC 身份字段已更新并立即生效', 'Simulated PLC identity updated and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function restoreSampleIdentity() {
  Object.assign(config.identity, {
    plcType: 'ILC 330 ETH',
    modelNumber: '2737193',
    firmwareVersion: '3.95T',
    firmwareDate: 'Mar  2 2012',
    firmwareTime: '09:39:02',
  })
  await applyIdentity()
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
    ElMessage.success(tr('治理与异常注入规则已保存', 'Governance & fault rules saved'))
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
    ElMessage.success(tr('已重新加载配置', 'Configuration reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const p = await pickOpenFile(tr('选择 PCWorx 服务端配置文件', 'Open PCWorx Server Config'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('pcworx-server.json', '*.json')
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
  unsubs.push(onEvent('pcworx:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('PLC 身份与子集说明', 'PLC Identity & Scope')" name="identity">
      <div style="display: flex; flex-direction: column; gap: 10px; overflow: auto; padding-right: 4px">
        <el-alert
          type="info"
          :closable="false"
          show-icon
          :title="tr(
            '协议边界声明：本模拟器仅实现 Digital Bond pcworx-info.nse 已公开核实的 Init1 / Init2 握手与 InfoRequest (0x01 0x06) 设备识别信息查询子集；不包含未公开的工程下载、在线调试、变量/梯形图修改等专有命令（收到未知子命令仅记录日志，不伪造业务应答）。',
            'Scope Notice: This simulator strictly implements the publicly verified Init1 / Init2 handshake and InfoRequest (0x01 0x06) device-identification query subset from pcworx-info.nse. Undocumented proprietary commands (project download, online debug, variable/ladder editing) are not implemented or fabricated.'
          )"
        />

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('模拟 PLC 识别信息（InfoResponse 固定偏移 C 字符串）', 'Simulated PLC Identity (InfoResponse Fixed-Offset C Strings)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" @click="restoreSampleIdentity">{{ tr('恢复 NSE 示例值', 'Restore NSE Sample') }}</el-button>
              <el-button size="small" type="primary" @click="applyIdentity">{{ tr('立即应用', 'Apply Now') }}</el-button>
            </div>
          </div>

          <el-form label-width="175px" style="max-width: 680px">
            <el-form-item :label="tr('PLC 类型 (偏移 30 / Lua 31)', 'PLC Type (off 30 / Lua 31)')">
              <el-input v-model="config.identity.plcType" maxlength="35" show-word-limit class="mono" />
            </el-form-item>
            <el-form-item :label="tr('型号 / 订货号 (偏移 152 / Lua 153)', 'Model Number (off 152 / Lua 153)')">
              <el-input v-model="config.identity.modelNumber" maxlength="255" show-word-limit class="mono" />
            </el-form-item>
            <el-form-item :label="tr('固件版本 (偏移 66 / Lua 67)', 'Firmware Version (off 66 / Lua 67)')">
              <el-input v-model="config.identity.firmwareVersion" maxlength="12" show-word-limit class="mono" />
            </el-form-item>
            <el-form-item :label="tr('固件日期 (偏移 79 / Lua 80)', 'Firmware Date (off 79 / Lua 80)')">
              <el-input v-model="config.identity.firmwareDate" maxlength="11" show-word-limit class="mono" placeholder="Mar  2 2012" />
            </el-form-item>
            <el-form-item :label="tr('固件时间 (偏移 91 / Lua 92)', 'Firmware Time (off 91 / Lua 92)')">
              <el-input v-model="config.identity.firmwareTime" maxlength="60" show-word-limit class="mono" placeholder="09:39:02" />
            </el-form-item>
          </el-form>
          <div class="muted mono" style="font-size: 11px">
            {{ tr('最近客户端标识：', 'Last client name: ') }}{{ stats.lastClientName || '—' }}
            · {{ tr('已分配最近 SID：', 'Last assigned SID: ') }}{{ stats.lastSessionId ? `0x${Number(stats.lastSessionId).toString(16).toUpperCase().padStart(2, '0')} (${stats.lastSessionId})` : '—' }}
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
        :identity-label="tr('会话 / 客户端标识', 'Session / Client')"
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
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/pcworx-server.json', 'Defaults to protocolSim/pcworx-server.json') }}</span>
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
          <div class="section-title">{{ tr('监听参数', 'Listener Settings') }}</div>
          <el-form inline label-width="126px">
            <el-form-item :label="tr('监听地址', 'Listen Host')">
              <el-input v-model="config.host" :disabled="running" class="mono" style="width: 150px" />
            </el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px">
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('监听端口', 'Listen Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" />
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
