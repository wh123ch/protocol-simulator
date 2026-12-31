<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('port')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const dataListenAddr = ref('')
const cmdListenAddr = ref('')
const conns = ref([])
const recentData = ref([])
const serialPorts = ref([])
const pushPayload = ref('Hello from NPort')
const pushFormat = ref('text')
const pushAppendCRLF = ref(false)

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
  cmdConns: 0,
  dataConns: 0,
  asppCmds: 0,
  pollingTx: 0,
  aliveRx: 0,
  notifyTx: 0,
  dataRxMsg: 0,
  dataTxMsg: 0,
  bridgeOpen: false,
})

const line = reactive({
  baudRate: 9600,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  dtr: true,
  rts: true,
  hwCts: false,
  hwDsr: false,
  ixon: false,
  ixoff: false,
  xonChar: 17,
  xoffChar: 19,
  txFifo: 16,
})

const modem = reactive({ dsr: true, cts: true, dcd: true, ri: false })
const notifyEnabled = ref(true)
const breakActive = ref(false)
const xoffPaused = ref(false)
const iqueueBytes = ref(0)
const oqueueBytes = ref(0)
const lastAliveAt = ref('')
const serialErr = ref('')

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
  port: 950,
  cmdPort: 966,
  transport: 'tcp',
  deviceName: 'NPort-5150A-Sim',
  dataMode: 'echo',
  templateFormat: 'text',
  templatePayload: 'OK\r\n',
  pollingIntervalMs: 5000,
  notifyEnabled: true,
  bridgeSerial: false,
  serial: {
    portName: '',
    baudRate: 9600,
    dataBits: 8,
    parity: 'N',
    stopBits: '1',
    timeoutMs: 500,
    frameGapMs: 0,
  },
  initLine: { ...line },
  initModem: { ...modem },
  governance: defaultGovernance(),
})

const dataModeOptions = computed(() => [
  { value: 'echo', label: tr('虚拟回显 (Echo)', 'Virtual Echo') },
  { value: 'template', label: tr('模板应答 (Template)', 'Template Reply') },
  { value: 'sink', label: tr('仅接收统计 (Sink)', 'Sink Only') },
])

const payloadFormatOptions = computed(() => [
  { value: 'text', label: tr('文本', 'Text') },
  { value: 'hex', label: 'HEX' },
])

const parityOptions = computed(() => [
  { value: 'N', label: tr('N (无校验)', 'N (None)') },
  { value: 'E', label: tr('E (偶校验)', 'E (Even)') },
  { value: 'O', label: tr('O (奇校验)', 'O (Odd)') },
])

const opOptions = computed(() => [
  { value: 'PORT_INIT', label: 'PORT_INIT (0x2C)' },
  { value: 'IOCTL', label: 'IOCTL (0x10)' },
  { value: 'FLOWCTRL', label: 'FLOWCTRL (0x11)' },
  { value: 'LINECTRL', label: 'LINECTRL (0x12)' },
  { value: 'LSTATUS', label: 'LSTATUS (0x13)' },
  { value: 'FLUSH', label: 'FLUSH (0x14)' },
  { value: 'IQUEUE', label: 'IQUEUE (0x15)' },
  { value: 'OQUEUE', label: 'OQUEUE (0x16)' },
  { value: 'SETBAUD', label: 'SETBAUD (0x17)' },
  { value: 'START_BREAK', label: 'START_BREAK (0x21)' },
  { value: 'STOP_BREAK', label: 'STOP_BREAK (0x22)' },
  { value: 'WAIT_OQUEUE', label: 'WAIT_OQUEUE (0x2F)' },
  { value: 'DATA', label: tr('DATA (数据通道接收)', 'DATA (Data RX)') },
  { value: 'DATA_TX', label: tr('DATA_TX (数据通道应答)', 'DATA_TX (Data TX)') },
])

const extraStats = computed(() => [
  { label: tr('Data 连接', 'Data Conns'), value: stats.dataConns ?? 0, tone: 'ok' },
  { label: tr('Cmd 连接', 'Cmd Conns'), value: stats.cmdConns ?? 0, tone: 'ok' },
  { label: tr('ASPP 命令', 'ASPP Cmds'), value: stats.asppCmds ?? 0 },
  { label: 'POLLING TX', value: stats.pollingTx ?? 0 },
  { label: 'ALIVE RX', value: stats.aliveRx ?? 0, tone: 'ok' },
  { label: 'NOTIFY TX', value: stats.notifyTx ?? 0 },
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
    port: Number(config.port) || 950,
    cmdPort: config.cmdPort === 0 ? 0 : Number(config.cmdPort) || 966,
    transport: 'tcp',
    deviceName: String(config.deviceName || 'NPort-5150A-Sim').trim(),
    dataMode: config.dataMode,
    templateFormat: config.templateFormat,
    templatePayload: String(config.templatePayload ?? ''),
    pollingIntervalMs: Number(config.pollingIntervalMs) || 0,
    notifyEnabled: Boolean(config.notifyEnabled),
    bridgeSerial: Boolean(config.bridgeSerial),
    serial: { ...config.serial },
    initLine: { ...config.initLine },
    initModem: { ...config.initModem },
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.recentData)) recentData.value = p.recentData
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.dataListenAddr !== undefined) dataListenAddr.value = p.dataListenAddr
  if (p.cmdListenAddr !== undefined) cmdListenAddr.value = p.cmdListenAddr
  if (p.line) Object.assign(line, p.line)
  if (p.modem) Object.assign(modem, p.modem)
  if (p.notifyEnabled !== undefined) notifyEnabled.value = Boolean(p.notifyEnabled)
  if (p.breakActive !== undefined) breakActive.value = Boolean(p.breakActive)
  if (p.xoffPaused !== undefined) xoffPaused.value = Boolean(p.xoffPaused)
  if (p.iqueueBytes !== undefined) iqueueBytes.value = Number(p.iqueueBytes) || 0
  if (p.oqueueBytes !== undefined) oqueueBytes.value = Number(p.oqueueBytes) || 0
  if (p.lastAliveAt !== undefined) lastAliveAt.value = p.lastAliveAt
  if (p.serialErr !== undefined) serialErr.value = p.serialErr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, serial, initLine, initModem, ...rest } = p.config
    Object.assign(config, rest)
    if (serial) Object.assign(config.serial, serial)
    if (initLine) Object.assign(config.initLine, initLine)
    if (initModem) Object.assign(config.initModem, initModem)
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

async function refreshSerialPorts() {
  try {
    const res = await invoke('list_serial_ports')
    serialPorts.value = Array.isArray(res?.ports) ? res.ports : []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyModem() {
  try {
    const res = await invoke('set_line_status', {
      dsr: Boolean(modem.dsr),
      cts: Boolean(modem.cts),
      dcd: Boolean(modem.dcd),
      ri: Boolean(modem.ri),
    })
    applyData(res, false)
    ElMessage.success(tr(`已更新虚拟线路状态 (推送 NOTIFY: ${res?.notified ?? 0})`, `Updated modem lines (NOTIFY pushed: ${res?.notified ?? 0})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function pushNotify(mask, label) {
  try {
    const res = await invoke('push_notify', { eventMask: mask, lsr: 0 })
    applyData(res, false)
    ElMessage.success(tr(`已推送 ${label} (${res?.notified ?? 0})`, `Pushed ${label} (${res?.notified ?? 0})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendPolling() {
  try {
    const res = await invoke('send_polling')
    applyData(res, false)
    ElMessage.success(tr(`已发送 POLLING 探测 (${res?.sent ?? 0})`, `Sent POLLING probe (${res?.sent ?? 0})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onPushData() {
  try {
    const res = await invoke('send_data', {
      data: pushPayload.value,
      format: pushFormat.value,
      appendCRLF: Boolean(pushAppendCRLF.value),
    })
    applyData(res, false)
    ElMessage.success(tr(`已向 ${res?.sent ?? 0} 个 Data 连接下发数据`, `Sent data to ${res?.sent ?? 0} Data client(s)`))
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
    const p = await pickOpenFile(tr('选择 Moxa NPort 配置文件', 'Open Moxa NPort Config File'), '*.json')
    if (p) applyData(await invoke('load_config_file', { path: p }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const p = await pickSaveFile('moxa-nport-server.json', '*.json')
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
  unsubs.push(onEvent('moxa-nport:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('虚拟串口与数据', 'Virtual Port & Data')" name="port">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title">
            <span>{{ tr('虚拟串口当前参数（由 ASPP 控制通道动态维护）', 'Active Virtual Serial State (updated via ASPP Command Channel)') }}</span>
            <div class="toolbar-group">
              <span v-if="dataListenAddr" class="muted mono" style="font-size: 11px">Data={{ dataListenAddr }} · Cmd={{ cmdListenAddr }}</span>
              <el-button size="small" :disabled="!running" @click="onSendPolling">{{ tr('发送 POLLING', 'Send POLLING') }}</el-button>
            </div>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px">
            <el-tag class="mono" size="small">{{ `${line.baudRate} ${line.dataBits}${line.parity}${line.stopBits}` }}</el-tag>
            <el-tag size="small" :type="line.dtr ? 'success' : 'info'">DTR: {{ line.dtr ? '1' : '0' }}</el-tag>
            <el-tag size="small" :type="line.rts ? 'success' : 'info'">RTS: {{ line.rts ? '1' : '0' }}</el-tag>
            <el-tag size="small" :type="line.hwCts || line.hwDsr ? 'primary' : 'info'">HW: {{ line.hwCts ? 'CTS' : '-' }}/{{ line.hwDsr ? 'DSR' : '-' }}</el-tag>
            <el-tag size="small" :type="line.ixon || line.ixoff ? 'primary' : 'info'">SW: {{ line.ixon ? 'IXON' : '-' }}/{{ line.ixoff ? 'IXOFF' : '-' }}</el-tag>
            <el-tag size="small" :type="notifyEnabled ? 'success' : 'warning'">NOTIFY: {{ notifyEnabled ? 'ON' : 'OFF' }}</el-tag>
            <el-tag v-if="breakActive" size="small" type="danger">BREAK</el-tag>
            <el-tag v-if="xoffPaused" size="small" type="warning">XOFF</el-tag>
            <span class="muted mono" style="font-size: 11px">IQ={{ iqueueBytes }}B · OQ={{ oqueueBytes }}B · FIFO={{ line.txFifo }}B</span>
            <span v-if="lastAliveAt" class="muted mono" style="font-size: 11px">{{ tr('最近 ALIVE:', 'Last ALIVE:') }} {{ lastAliveAt }}</span>
            <span v-if="stats.bridgeOpen" class="muted mono" style="font-size: 11px">{{ tr('物理串口桥接已开启', 'Serial bridge active') }}</span>
            <span v-if="serialErr" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ serialErr }}</span>
          </div>

          <div style="display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border)">
            <span class="muted" style="font-size: 12px">{{ tr('输入控制线 (切换后推送 MSR NOTIFY 0x26):', 'Modem Input Lines (pushes MSR NOTIFY 0x26):') }}</span>
            <el-checkbox v-model="modem.dsr" label="DSR" />
            <el-checkbox v-model="modem.cts" label="CTS" />
            <el-checkbox v-model="modem.dcd" label="DCD" />
            <el-checkbox v-model="modem.ri" label="RI" />
            <el-button size="small" type="primary" @click="applyModem">{{ tr('应用并推送 MSR', 'Apply & Push MSR') }}</el-button>
            <el-button size="small" @click="pushNotify(0x10, 'BREAK')">{{ tr('推送 Break', 'Push Break') }}</el-button>
            <el-button size="small" @click="pushNotify(0x01, 'PARITY')">{{ tr('推送 Parity', 'Push Parity') }}</el-button>
            <el-button size="small" @click="pushNotify(0x02, 'FRAMING')">{{ tr('推送 Framing', 'Push Framing') }}</el-button>
            <el-button size="small" @click="pushNotify(0x04, 'OVERRUN')">{{ tr('推送 Overrun', 'Push Overrun') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center">
            <span class="muted" style="font-size: 12px">{{ tr('主动下发 Data:', 'Push Data TX:') }}</span>
            <el-select v-model="pushFormat" style="width: 82px">
              <el-option v-for="o in payloadFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input v-model="pushPayload" class="mono" style="flex: 1; min-width: 180px" :placeholder="tr('文本或 HEX 字节', 'Text or HEX bytes')" @keyup.enter="onPushData" />
            <el-checkbox v-if="pushFormat === 'text'" v-model="pushAppendCRLF" label="CRLF" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onPushData">{{ tr('发送', 'Send') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
          <div class="section-title"><span>{{ tr(`Data 通道收发记录 (${recentData.length})`, `Data Channel History (${recentData.length})`) }}</span></div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="recentData" height="100%" border stripe size="small" :empty-text="tr('暂无 Data 通道报文', 'No Data channel frames yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="60" align="center" class-name="mono" />
              <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
              <el-table-column prop="length" :label="tr('字节', 'Len')" width="60" align="right" class-name="mono" />
              <el-table-column prop="rawHex" label="HEX" min-width="180" class-name="mono" />
              <el-table-column prop="text" :label="tr('文本预览', 'Text')" min-width="160" class-name="mono" />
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
        :identity-label="tr('通道类型', 'Channel')"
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
            <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/moxa-nport-server.json', 'Defaults to protocolSim/moxa-nport-server.json') }}</span>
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
          <div class="section-title">{{ tr('监听双端口与虚拟串口模式', 'Dual-Port Listener & Virtual Serial Mode') }}</div>
          <el-form inline label-width="148px">
            <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 145px" /></el-form-item>
            <el-form-item :label="tr('传输层协议', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
            </el-form-item>
            <el-form-item :label="tr('Data 端口', 'Data Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
            <el-form-item :label="tr('Command 端口', 'Command Port')"><el-input-number v-model="config.cmdPort" :min="0" :max="65535" :disabled="running" style="width: 105px" /><span class="muted" style="font-size: 11px; margin-left: 4px">{{ tr('0=端口+16', '0=port+16') }}</span></el-form-item>
            <el-form-item :label="tr('设备名称', 'Device Name')"><el-input v-model="config.deviceName" class="mono" style="width: 165px" /></el-form-item>
            <el-form-item :label="tr('数据通道模式', 'Data Mode')">
              <el-select v-model="config.dataMode" style="width: 185px">
                <el-option v-for="o in dataModeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('POLLING 周期(ms)', 'POLLING Interval(ms)')"><el-input-number v-model="config.pollingIntervalMs" :min="0" :max="60000" :step="1000" style="width: 118px" /><span class="muted" style="font-size: 11px; margin-left: 4px">{{ tr('0=关闭', '0=off') }}</span></el-form-item>
            <el-form-item :label="tr('启用 NOTIFY 推送', 'Enable NOTIFY')"><el-switch v-model="config.notifyEnabled" /></el-form-item>
          </el-form>
          <template v-if="config.dataMode === 'template'">
            <el-form inline label-width="148px">
              <el-form-item :label="tr('模板格式', 'Template Format')">
                <el-select v-model="config.templateFormat" style="width: 96px">
                  <el-option v-for="o in payloadFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('模板内容', 'Template Payload')"><el-input v-model="config.templatePayload" class="mono" style="width: 300px" /></el-form-item>
            </el-form>
          </template>
          <div style="border-top: 1px dashed var(--border); padding-top: 8px; margin-top: 6px">
            <el-form inline label-width="148px">
              <el-form-item :label="tr('桥接真实物理串口', 'Bridge Physical Serial')"><el-switch v-model="config.bridgeSerial" :disabled="running" /></el-form-item>
              <template v-if="config.bridgeSerial">
                <el-form-item :label="tr('串口号', 'Serial Port')">
                  <el-select v-model="config.serial.portName" filterable allow-create :disabled="running" style="width: 140px">
                    <el-option v-for="sp in serialPorts" :key="sp.name" :value="sp.name" :label="sp.name" />
                  </el-select>
                  <el-button size="small" :icon="Refresh" style="margin-left: 4px" @click="refreshSerialPorts" />
                </el-form-item>
                <el-form-item :label="tr('波特率', 'Baud')"><el-input-number v-model="config.serial.baudRate" :min="50" :max="921600" :disabled="running" style="width: 115px" /></el-form-item>
                <el-form-item :label="tr('数据位', 'Data Bits')"><el-input-number v-model="config.serial.dataBits" :min="5" :max="8" :disabled="running" style="width: 82px" /></el-form-item>
                <el-form-item :label="tr('校验', 'Parity')">
                  <el-select v-model="config.serial.parity" :disabled="running" style="width: 115px">
                    <el-option v-for="o in parityOptions" :key="o.value" :value="o.value" :label="o.label" />
                  </el-select>
                </el-form-item>
                <el-form-item :label="tr('停止位', 'Stop Bits')">
                  <el-select v-model="config.serial.stopBits" :disabled="running" style="width: 80px">
                    <el-option value="1" label="1" />
                    <el-option value="2" label="2" />
                  </el-select>
                </el-form-item>
              </template>
            </el-form>
          </div>
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
