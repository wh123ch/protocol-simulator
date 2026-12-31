<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('ctrl')

const config = reactive({
  host: '127.0.0.1',
  port: 950,
  cmdPort: 966,
  transport: 'tcp',
  connectTimeoutMs: 5000,
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  aliveIntervalMs: 5000,
  initOnConnect: true,
  line: {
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
  },
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  dataPeer: '',
  cmdPeer: '',
  lastAliveAt: '',
  lastNotify: '',
  lastOQueue: 0,
  lastIQueue: 0,
  totalCmdTx: 0,
  totalCmdRx: 0,
  totalDataTx: 0,
  totalDataRx: 0,
  dataRxBytes: 0,
  dataTxBytes: 0,
  pollingRx: 0,
  aliveTx: 0,
  notifyRx: 0,
  breakActive: false,
  notifyEnabled: true,
})

const modem = reactive({ dsr: false, cts: false, dcd: false, ri: false })
const recentData = ref([])
const dataPayload = ref('Hello NPort')
const dataFormat = ref('text')
const dataAppendCRLF = ref(false)
const rawCmdHex = ref('13 00')
const breakDurationMs = ref(250)
const flushMode = ref(2)

const baudOptions = computed(() => [
  300, 600, 1200, 1800, 2400, 4800, 7200, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600,
].map((v) => ({ value: v, label: `${v}` })))

const parityOptions = computed(() => [
  { value: 'N', label: tr('N (无校验)', 'N (None)') },
  { value: 'E', label: tr('E (偶校验)', 'E (Even)') },
  { value: 'O', label: tr('O (奇校验)', 'O (Odd)') },
  { value: 'M', label: 'M (Mark)' },
  { value: 'S', label: 'S (Space)' },
])

const flushOptions = computed(() => [
  { value: 0, label: tr('0 - RX 接收缓冲', '0 - RX Buffer') },
  { value: 1, label: tr('1 - TX 发送缓冲', '1 - TX Buffer') },
  { value: 2, label: tr('2 - ALL 全部缓冲', '2 - ALL Buffers') },
])

const payloadFormatOptions = computed(() => [
  { value: 'text', label: tr('文本', 'Text') },
  { value: 'hex', label: 'HEX' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('双通道已连接', 'Dual-Channel Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 950,
    cmdPort: config.cmdPort === 0 ? 0 : Number(config.cmdPort) || 966,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    aliveIntervalMs: Number(config.aliveIntervalMs) || 0,
    line: { ...config.line, baudRate: Number(config.line.baudRate) || 9600 },
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.modem) Object.assign(modem, s.modem)
  if (Array.isArray(s.recentData)) recentData.value = s.recentData
  if (includeConfig && s.config) {
    const { line: cfgLine, ...rest } = s.config
    Object.assign(config, rest)
    if (cfgLine) Object.assign(config.line, cfgLine)
  } else if (s.line) {
    Object.assign(config.line, s.line)
  }
}

async function runCmd(method, params, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(typeof okMsg === 'function' ? okMsg(res) : okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const onReconnect = () => runCmd('reconnect', null, tr('已触发立即重连', 'Immediate reconnect triggered'))
const onPortInit = () => runCmd('port_init', { ...config.line, baudRate: Number(config.line.baudRate) || 9600 }, tr('已下发 PORT_INIT 串口参数', 'PORT_INIT applied'))
const onSetBaud = () => runCmd('set_baud', { baudRate: Number(config.line.baudRate) || 9600 }, tr('已下发 SETBAUD', 'SETBAUD applied'))
const onLineCtrl = () => runCmd('set_linectrl', { dtr: Boolean(config.line.dtr), rts: Boolean(config.line.rts) }, tr('已更新 DTR/RTS', 'DTR/RTS updated'))
const onFlowCtrl = () => runCmd('set_flowctrl', { hwCts: Boolean(config.line.hwCts), hwDsr: Boolean(config.line.hwDsr), ixon: Boolean(config.line.ixon), ixoff: Boolean(config.line.ixoff) }, tr('已更新流控', 'Flow control updated'))
const onSendBreak = () => runCmd('send_break', { durationMs: Number(breakDurationMs.value) || 250 }, tr('Break 脉冲已完成', 'Break pulse completed'))
const onFlush = () => runCmd('flush', { mode: Number(flushMode.value) }, tr('已执行 FLUSH', 'FLUSH executed'))
const onLStatus = () => runCmd('query_lstatus', null, tr('已查询 LSTATUS', 'LSTATUS queried'))
const onOQueue = () => runCmd('query_oqueue', null, (r) => tr(`OQUEUE = ${r?.result ?? 0} B`, `OQUEUE = ${r?.result ?? 0} B`))
const onIQueue = () => runCmd('query_iqueue', null, (r) => tr(`IQUEUE = ${r?.result ?? 0} B`, `IQUEUE = ${r?.result ?? 0} B`))
const onWaitOQueue = () => runCmd('wait_oqueue', { timeoutMs: 500 }, (r) => tr(`WAIT_OQUEUE = ${r?.result ?? 0} B`, `WAIT_OQUEUE = ${r?.result ?? 0} B`))
const onSetNotify = (en) => runCmd('set_notify', { enabled: en }, en ? tr('已开启 NOTIFY', 'NOTIFY enabled') : tr('已关闭 NOTIFY', 'NOTIFY disabled'))
const onSetXon = (xon) => runCmd('set_xon_xoff', { xon }, xon ? 'SETXON OK' : 'SETXOFF OK')
const onSendPolling = () => runCmd('send_polling', null, (r) => tr(`收到应答: ${r?.replyHex || 'OK'}`, `Reply: ${r?.replyHex || 'OK'}`))
const onSendAlive = () => runCmd('send_alive', null, tr('已发送 ALIVE 心跳', 'ALIVE heartbeat sent'))
const onSendRawCmd = () => runCmd('send_raw_cmd', { hex: rawCmdHex.value }, (r) => tr(`应答: ${r?.replyHex || 'OK'}`, `Reply: ${r?.replyHex || 'OK'}`))
const onSendData = () => runCmd('send_data', { data: dataPayload.value, format: dataFormat.value, appendCRLF: Boolean(dataAppendCRLF.value) }, tr('数据已发送', 'Data sent'))
const onClearData = () => runCmd('clear_data_log', null, null)

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('moxa-nport:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">CMD={{ status.totalCmdTx }}/{{ status.totalCmdRx }} · DATA={{ status.dataTxBytes }}/{{ status.dataRxBytes }}B · ALIVE={{ status.aliveTx }}</span>
          <span v-if="status.lastAliveAt" class="muted mono" style="font-size: 11px">{{ tr('心跳:', 'Alive:') }} {{ status.lastAliveAt }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="102px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('Data 端口', 'Data Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('Cmd 端口', 'Cmd Port')"><el-input-number v-model="config.cmdPort" :min="0" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('ALIVE(ms)', 'ALIVE(ms)')"><el-input-number v-model="config.aliveIntervalMs" :min="0" :max="60000" :step="1000" :disabled="running" style="width: 105px" /></el-form-item>
        <el-form-item :label="tr('连接初始化', 'Init on Connect')"><el-checkbox v-model="config.initOnConnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 102px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('ASPP 串口控制', 'ASPP Serial Control')" name="ctrl">
        <div style="display: flex; flex-direction: column; gap: 8px; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('串口参数与流控 (PORT_INIT / SETBAUD / FLOWCTRL)', 'Serial Params & Flow Control') }}</span></div>
            <el-form inline label-width="96px">
              <el-form-item :label="tr('波特率', 'Baud Rate')">
                <el-select v-model="config.line.baudRate" filterable allow-create style="width: 118px">
                  <el-option v-for="b in baudOptions" :key="b.value" :value="b.value" :label="b.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('数据位', 'Data Bits')">
                <el-select v-model="config.line.dataBits" style="width: 72px">
                  <el-option v-for="d in [5, 6, 7, 8]" :key="d" :value="d" :label="String(d)" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('校验', 'Parity')">
                <el-select v-model="config.line.parity" style="width: 118px">
                  <el-option v-for="o in parityOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('停止位', 'Stop Bits')">
                <el-select v-model="config.line.stopBits" style="width: 72px">
                  <el-option value="1" label="1" />
                  <el-option value="2" label="2" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('硬件流控', 'HW Flow')">
                <el-checkbox v-model="config.line.hwCts" label="CTS" />
                <el-checkbox v-model="config.line.hwDsr" label="DSR" />
              </el-form-item>
              <el-form-item :label="tr('软件流控', 'SW Flow')">
                <el-checkbox v-model="config.line.ixon" label="IXON" />
                <el-checkbox v-model="config.line.ixoff" label="IXOFF" />
              </el-form-item>
            </el-form>
            <div style="display: flex; gap: 8px; flex-wrap: wrap">
              <el-button type="primary" :disabled="!running" @click="onPortInit">{{ tr('下发 PORT_INIT (0x2C)', 'Send PORT_INIT (0x2C)') }}</el-button>
              <el-button :disabled="!running" @click="onSetBaud">{{ tr('单独 SETBAUD (0x17)', 'Send SETBAUD (0x17)') }}</el-button>
              <el-button :disabled="!running" @click="onFlowCtrl">{{ tr('单独 FLOWCTRL (0x11)', 'Send FLOWCTRL (0x11)') }}</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('控制线 (LINECTRL)、线路状态 (LSTATUS / NOTIFY)', 'Modem Lines & Status') }}</span></div>
            <div style="display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px">
              <el-checkbox v-model="config.line.dtr" label="DTR" />
              <el-checkbox v-model="config.line.rts" label="RTS" />
              <el-button size="small" type="primary" :disabled="!running" @click="onLineCtrl">{{ tr('应用 DTR/RTS (0x12)', 'Apply DTR/RTS (0x12)') }}</el-button>
              <span class="muted">|</span>
              <el-tag size="small" :type="modem.dsr ? 'success' : 'info'">DSR: {{ modem.dsr ? '1' : '0' }}</el-tag>
              <el-tag size="small" :type="modem.cts ? 'success' : 'info'">CTS: {{ modem.cts ? '1' : '0' }}</el-tag>
              <el-tag size="small" :type="modem.dcd ? 'success' : 'info'">DCD: {{ modem.dcd ? '1' : '0' }}</el-tag>
              <el-tag size="small" :type="modem.ri ? 'warning' : 'info'">RI: {{ modem.ri ? '1' : '0' }}</el-tag>
              <span v-if="status.lastNotify" class="muted mono" style="font-size: 11px">{{ tr('最近通知:', 'Last Notify:') }} {{ status.lastNotify }}</span>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center">
              <el-button size="small" :disabled="!running" @click="onLStatus">{{ tr('查询 LSTATUS (0x13)', 'Query LSTATUS (0x13)') }}</el-button>
              <el-button size="small" :disabled="!running" @click="onOQueue">{{ `OQUEUE (${status.lastOQueue}B)` }}</el-button>
              <el-button size="small" :disabled="!running" @click="onIQueue">{{ `IQUEUE (${status.lastIQueue}B)` }}</el-button>
              <el-button size="small" :disabled="!running" @click="onWaitOQueue">WAIT_OQUEUE (0x2F)</el-button>
              <el-button size="small" :disabled="!running" @click="onSetNotify(true)">START_NOTIFY (0x24)</el-button>
              <el-button size="small" :disabled="!running" @click="onSetNotify(false)">STOP_NOTIFY (0x25)</el-button>
              <el-button size="small" :disabled="!running" @click="onSetXon(true)">SETXON (0x33)</el-button>
              <el-button size="small" :disabled="!running" @click="onSetXon(false)">SETXOFF (0x34)</el-button>
              <el-button size="small" :disabled="!running" @click="onSendPolling">POLLING (0x27)</el-button>
              <el-button size="small" :disabled="!running" @click="onSendAlive">ALIVE (0x28)</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('Break / Flush 与原始 ASPP 帧', 'Break / Flush & Raw ASPP Command') }}</span></div>
            <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px">
              <span class="muted" style="font-size: 12px">Break (ms)</span>
              <el-input-number v-model="breakDurationMs" :min="50" :max="5000" :step="50" style="width: 100px" />
              <el-button size="small" type="warning" :disabled="!running" @click="onSendBreak">{{ tr('发送 Break (0x21/0x22)', 'Send Break (0x21/0x22)') }}</el-button>
              <span class="muted">|</span>
              <el-select v-model="flushMode" style="width: 165px">
                <el-option v-for="o in flushOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button size="small" :disabled="!running" @click="onFlush">{{ tr('执行 Flush (0x14)', 'Flush (0x14)') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px">
              <el-input v-model="rawCmdHex" class="mono" :placeholder="tr('原始 ASPP HEX，如 13 00 或 12 02 01 01', 'Raw ASPP HEX, e.g. 13 00 or 12 02 01 01')" @keyup.enter="onSendRawCmd" />
              <el-button :icon="Promotion" :disabled="!running" @click="onSendRawCmd">{{ tr('发送原始命令', 'Send Raw Cmd') }}</el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`数据通道 (${recentData.length})`, `Data Channel (${recentData.length})`)" name="data">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
              <el-select v-model="dataFormat" style="width: 82px">
                <el-option v-for="o in payloadFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-input v-model="dataPayload" class="mono" style="flex: 1; min-width: 200px" :placeholder="tr('输入串口 HEX 或文本数据', 'Enter serial HEX or text payload')" @keyup.enter="onSendData" />
              <el-checkbox v-if="dataFormat === 'text'" v-model="dataAppendCRLF" label="CRLF" />
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onSendData">{{ tr('发送数据', 'Send Data') }}</el-button>
              <el-button :icon="Delete" @click="onClearData">{{ tr('清空', 'Clear') }}</el-button>
            </div>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="recentData" height="100%" border stripe size="small" :empty-text="tr('暂无串口数据收发记录', 'No serial data traffic yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="60" align="center" class-name="mono" />
              <el-table-column prop="peer" :label="tr('对端', 'Peer')" width="142" class-name="mono" />
              <el-table-column prop="length" :label="tr('字节', 'Len')" width="60" align="right" class-name="mono" />
              <el-table-column prop="rawHex" label="HEX" min-width="180" class-name="mono" />
              <el-table-column prop="text" :label="tr('文本预览', 'Text')" min-width="160" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
