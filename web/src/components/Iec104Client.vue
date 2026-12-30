<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Promotion, Search, Delete, Download, Upload, FolderOpened, Plus } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'

const props = defineProps({
  running: Boolean,
})

const tab = ref('points')
const showAdv = ref(false)

const config = reactive({
  host: '127.0.0.1',
  port: 2404,
  commonAddress: 1,
  t0: 10,
  t1: 15,
  t2: 10,
  t3: 20,
  k: 12,
  w: 8,
  appParams: { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0 },
  autoStartDt: true,
  autoGi: false,
  periodicGiSec: 0,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})

const status = reactive({
  state: 'stopped',
  dataActive: false,
  remoteAddr: '',
  localAddr: '',
  sendSeq: 0,
  recvSeq: 0,
  unackedSent: 0,
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalEvents: 0,
  totalErrors: 0,
})

const points = ref([])
const events = ref([])
const polls = ref([])

// File transfer state
const remoteFiles = ref([])
const uploadLocalPath = ref('')
const uploadNOF = ref(100)
const fileBusy = ref(false)
const fileProgress = ref(null)
const lastFileResult = ref(null)

const cmdForm = reactive({
  ca: 1,
  ioa: 1,
  withTime: false,
  scOn: true,
  dcDpi: 2,
  rcDpi: 2,
  boHex: '000500A3',
  seType: 50,
  seFloat: 120.5,
  seInt: 6,
  selectExec: false,
  qu: 0,
  deactType: 45,
  qoi: 20,
  ciRqt: 5,
  ciFrz: 0,
  qrp: 1,
  delayMs: 250,
  tscHex: '55AA',
  pmType: 112,
  pmKpa: 1,
  pmLpc: false,
  pmPop: false,
  pmFloat: 0.5,
  pmInt: 10,
  paQpa: 3,
  logNof: 1,
  rawHex: '68 04 43 00 00 00',
})
const lastRaw = ref('')

function parseHexU32(s) {
  const clean = String(s || '').replace(/^0x/i, '').replace(/[^0-9a-fA-F]/g, '')
  const v = Number.parseInt(clean || '0', 16)
  return Number.isFinite(v) ? (v >>> 0) : 0
}

const statusLabel = computed(() => {
  switch (status.state) {
    case 'active': return tr('已激活 (STARTDT)', 'Active (STARTDT)')
    case 'connected': return tr('已连接 (未激活)', 'Connected (inactive)')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

function buildConfigPayload() {
  return { ...config, appParams: { ...config.appParams } }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) {
      Object.assign(config, snap.config)
      config.appParams = { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0, ...(snap.config.appParams || {}) }
      cmdForm.ca = config.commonAddress || 1
    }
    if (snap.status) Object.assign(status, snap.status)
    points.value = Array.isArray(snap.points) ? snap.points : []
    events.value = Array.isArray(snap.events) ? snap.events : []
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(tr(`加载 IEC 104 客户端状态失败: ${formatError(e)}`, `Failed to load IEC 104 client status: ${formatError(e)}`))
  }
}

function requireConnected() {
  if (status.state !== 'connected' && status.state !== 'active') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 IEC 104 连接', 'Click "Start Connection" at top-right to establish IEC 104 first'))
    return false
  }
  return true
}

async function runCmd(name, payload, okMsg) {
  if (!requireConnected()) return
  try {
    const res = await invoke(name, payload)
    if (res?.rawHex) lastRaw.value = res.rawHex
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const onStartDT = () => runCmd('start_dt', {}, tr('已发送 STARTDT act', 'Sent STARTDT act'))
const onStopDT = () => runCmd('stop_dt', {}, tr('已发送 STOPDT act', 'Sent STOPDT act'))
const onTestFR = () => runCmd('test_fr', {}, tr('已发送 TESTFR act', 'Sent TESTFR act'))
const onGI = () => runCmd('general_interrogation', { ca: config.commonAddress, qoi: cmdForm.qoi }, tr(`已发送召唤 C_IC_NA_1 (QOI=${cmdForm.qoi})`, `Sent GI C_IC_NA_1 (QOI=${cmdForm.qoi})`))
const onCI = () => {
  const qcc = (cmdForm.ciRqt & 0x3F) | ((cmdForm.ciFrz & 0x03) << 6)
  return runCmd('counter_interrogation', { ca: config.commonAddress, qcc }, tr(`已发送计数召 C_CI_NA_1 (QCC=0x${qcc.toString(16).toUpperCase()})`, `Sent Counter GI C_CI_NA_1 (QCC=0x${qcc.toString(16).toUpperCase()})`))
}
const onClockSync = () => runCmd('clock_sync', { ca: config.commonAddress, timeMs: Date.now() }, tr('已发送时钟同步 C_CS_NA_1', 'Sent Clock Sync C_CS_NA_1'))
const onTestCmd = () => runCmd('test_command', { ca: config.commonAddress, tsc: parseHexU32(cmdForm.tscHex) & 0xFFFF }, tr('已发送测试命令 C_TS_NA_1 (T104)', 'Sent Test Cmd C_TS_NA_1 (T104)'))
const onTestCmdTime = () => runCmd('test_command_time', { ca: config.commonAddress, tsc: parseHexU32(cmdForm.tscHex) & 0xFFFF, timeMs: Date.now() }, tr('已发送带时标测试 C_TS_TA_1 (T107)', 'Sent Timed Test C_TS_TA_1 (T107)'))
const onDelayAcq = () => runCmd('delay_acquisition', { ca: cmdForm.ca, elapsedMs: cmdForm.delayMs }, tr(`已发送延时获得 C_CD_NA_1 (${cmdForm.delayMs}ms)`, `Sent Delay Acq C_CD_NA_1 (${cmdForm.delayMs}ms)`))
const onResetProc = () => runCmd('reset_process', { ca: config.commonAddress, qrp: cmdForm.qrp }, tr(`已发送复位进程 C_RP_NA_1 (QRP=${cmdForm.qrp})`, `Sent Reset Proc C_RP_NA_1 (QRP=${cmdForm.qrp})`))
const onReadPoint = () => runCmd('read_point', { ca: cmdForm.ca, ioa: cmdForm.ioa }, tr(`已发送读命令 IOA=${cmdForm.ioa}`, `Sent Read Cmd IOA=${cmdForm.ioa}`))
const onSingleCmd = () => runCmd('single_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, on: cmdForm.scOn, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, tr(`已发送单点遥控 ${cmdForm.withTime ? 'C_SC_TA_1 (T58)' : 'C_SC_NA_1 (T45)'}`, `Sent Single Cmd ${cmdForm.withTime ? 'C_SC_TA_1 (T58)' : 'C_SC_NA_1 (T45)'}`))
const onDoubleCmd = () => runCmd('double_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, dpi: cmdForm.dcDpi, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, tr(`已发送双点遥控 ${cmdForm.withTime ? 'C_DC_TA_1 (T59)' : 'C_DC_NA_1 (T46)'}`, `Sent Double Cmd ${cmdForm.withTime ? 'C_DC_TA_1 (T59)' : 'C_DC_NA_1 (T46)'}`))
const onRegulatingCmd = () => runCmd('regulating_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, dpi: cmdForm.rcDpi, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, tr(`已发送升降步命令 ${cmdForm.withTime ? 'C_RC_TA_1 (T60)' : 'C_RC_NA_1 (T47)'}`, `Sent Reg Step Cmd ${cmdForm.withTime ? 'C_RC_TA_1 (T60)' : 'C_RC_NA_1 (T47)'}`))
const onBitstringCmd = () => runCmd('bitstring_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, uintVal: parseHexU32(cmdForm.boHex), withTime: cmdForm.withTime }, tr(`已发送比特串命令 ${cmdForm.withTime ? 'C_BO_TA_1 (T64)' : 'C_BO_NA_1 (T51)'}`, `Sent Bitstring Cmd ${cmdForm.withTime ? 'C_BO_TA_1 (T64)' : 'C_BO_NA_1 (T51)'}`))
const onSetpoint = () => runCmd('setpoint', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.seType, floatVal: cmdForm.seFloat, intVal: cmdForm.seInt, selectExec: cmdForm.selectExec, ql: 0, withTime: cmdForm.withTime }, tr('已发送设点命令', 'Sent setpoint command'))
const onDeactivateCmd = () => runCmd('deactivate_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.deactType, on: cmdForm.scOn, dpi: cmdForm.dcDpi, floatVal: cmdForm.seFloat, intVal: cmdForm.seInt }, tr(`已发送停止激活 COT=8 (T${cmdForm.deactType})`, `Sent Deactivate COT=8 (T${cmdForm.deactType})`))
const onSendParam = () => {
  const qpm = (cmdForm.pmKpa & 0x3F) | (cmdForm.pmLpc ? 0x40 : 0) | (cmdForm.pmPop ? 0x80 : 0)
  return runCmd('send_parameter', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.pmType, floatVal: cmdForm.pmFloat, intVal: cmdForm.pmInt, qpm }, tr(`已发送参数命令 T${cmdForm.pmType} (QPM=0x${qpm.toString(16).toUpperCase()})`, `Sent Parameter T${cmdForm.pmType} (QPM=0x${qpm.toString(16).toUpperCase()})`))
}
const onActivateParam = (deact = false) => runCmd('activate_parameter', { ca: cmdForm.ca, ioa: cmdForm.ioa, qpa: cmdForm.paQpa, deact }, tr(`已发送 P_AC_NA_1 (T113) ${deact ? '停止激活' : '激活'}`, `Sent P_AC_NA_1 (T113) ${deact ? 'Deactivate' : 'Activate'}`))
const onQueryLog = () => runCmd('query_log', { ca: cmdForm.ca, nof: cmdForm.logNof, startMs: Date.now() - 3600_000, stopMs: Date.now() }, tr(`已发送查询日志 F_SC_NB_1 (T127, NOF=${cmdForm.logNof})`, `Sent Query Log F_SC_NB_1 (T127, NOF=${cmdForm.logNof})`))
const onSendRaw = () => runCmd('send_raw', { hex: cmdForm.rawHex }, tr('已发送原始 APDU', 'Sent raw APDU'))

async function onClearPoints() {
  await invoke('clear_points')
  points.value = []
}
async function onClearEvents() {
  await invoke('clear_events')
  events.value = []
}
async function onClearStats() {
  await invoke('clear_stats')
}

function addPollTask() {
  polls.value.push({
    id: `104-poll-${Date.now()}`,
    name: `${tr('轮询', 'Poll ')}${polls.value.length + 1}`,
    enabled: false,
    action: 'gi',
    ca: config.commonAddress || 1,
    ioa: 16385,
    intervalMs: 5000,
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
    lastValue: '',
    lastError: '',
  })
}

async function savePolls() {
  try {
    const clean = polls.value.map((t) => ({
      id: t.id,
      name: t.name,
      enabled: !!t.enabled,
      action: t.action || 'gi',
      ca: Number(t.ca) || 1,
      ioa: Number(t.ioa) || 0,
      intervalMs: Number(t.intervalMs) || 5000,
    }))
    polls.value = (await invoke('set_polls', clean)) || []
    ElMessage.success(tr('IEC104 轮询任务已保存并生效', 'IEC 104 poll tasks saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((t) => { t.enabled = enabled })
  await savePolls()
}

async function exportPolls() {
  const clean = polls.value.map(({ id, name, enabled, action, ca, ioa, intervalMs }) => ({
    id, name, enabled, action, ca, ioa, intervalMs,
  }))
  const saved = await saveTextFile('iec104-poll-tasks.json', JSON.stringify(clean, null, 2))
  if (saved) ElMessage.success(tr(`已导出到 ${saved}`, `Exported to ${saved}`))
}

async function importPolls() {
  try {
    const text = await openTextFile(tr('导入 IEC104 轮询任务 JSON', 'Import IEC 104 Poll Tasks JSON'), '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success(tr('已导入 IEC104 轮询任务', 'IEC 104 poll tasks imported'))
  } catch (e) {
    ElMessage.error(tr(`导入失败: ${formatError(e)}`, `Import failed: ${formatError(e)}`))
  }
}
async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function formatFileSize(bytes) {
  const n = Number(bytes || 0)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

async function onBrowseFiles() {
  if (!requireConnected()) return
  fileBusy.value = true
  try {
    const res = await invoke('browse_files', { ca: config.commonAddress })
    remoteFiles.value = Array.isArray(res?.files) ? res.files : []
    ElMessage.success(tr(`查询到 ${remoteFiles.value.length} 个文件`, `Found ${remoteFiles.value.length} file(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const chosen = await pickOpenFile(tr('选择要通过 IEC 104 上传的本地文件', 'Select Local File to Upload via IEC 104'), '*.*')
    if (chosen) uploadLocalPath.value = chosen
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUploadFile() {
  if (!requireConnected()) return
  if (!uploadLocalPath.value.trim()) {
    ElMessage.warning(tr('请先选择本地文件', 'Select a local file first'))
    return
  }
  fileBusy.value = true
  lastFileResult.value = null
  try {
    const res = await invoke('upload_file', {
      ca: config.commonAddress,
      nof: uploadNOF.value,
      localPath: uploadLocalPath.value.trim(),
    })
    lastFileResult.value = { kind: tr('上传 (F_FR/SR/SG/LS/AF)', 'Upload (F_FR/SR/SG/LS/AF)'), ...res }
    ElMessage.success(tr(`上传成功: NOF=${res.nof} (${formatFileSize(res.bytes)})`, `Uploaded: NOF=${res.nof} (${formatFileSize(res.bytes)})`))
    await onBrowseFiles()
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onDownloadFile(row) {
  if (!requireConnected()) return
  let localPath = ''
  try {
    localPath = await pickSaveFile(`NOF_${row.nof}.bin`, '*.*')
  } catch (e) {
    ElMessage.error(formatError(e))
    return
  }
  if (!localPath) return
  fileBusy.value = true
  fileProgress.value = { direction: 'download', nof: row.nof, bytes: 0, total: row.size || 0 }
  lastFileResult.value = null
  try {
    const res = await invoke('download_file', { ca: config.commonAddress, nof: row.nof, localPath })
    lastFileResult.value = { kind: tr('下载 (Select/Req/Seg/LS/AF)', 'Download (Select/Req/Seg/LS/AF)'), ...res }
    ElMessage.success(tr(`下载成功: NOF=${row.nof} (${formatFileSize(res.bytes)})`, `Downloaded: NOF=${row.nof} (${formatFileSize(res.bytes)})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onDeleteRemoteFile(row) {
  if (!requireConnected()) return
  try {
    await ElMessageBox.confirm(
      tr(`确认删除子站文件 NOF=${row.nof}？`, `Delete remote file NOF=${row.nof}?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    await invoke('delete_file', { ca: config.commonAddress, nof: row.nof })
    ElMessage.success(tr(`已删除 NOF=${row.nof}`, `Deleted NOF=${row.nof}`))
    await onBrowseFiles()
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('iec104:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('iec104:client_points', (list) => { if (Array.isArray(list)) points.value = list }))
  unsubs.push(onEvent('iec104:client_events', (list) => { if (Array.isArray(list)) events.value = list }))
  unsubs.push(onEvent('iec104:polls', (list) => mergePollResults(polls.value, list)))
  unsubs.push(onEvent('iec104:file_progress', (p) => { if (p) fileProgress.value = p }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Connection & Live Point Table -->
    <el-tab-pane :label="tr(`连接与实时点表 (${points.length})`, `Live Points (${points.length})`)" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">{{ tr('子站IP', 'Server IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
              <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" />
              <span class="muted">CA</span><el-input-number v-model="config.commonAddress" :min="1" :max="65534" controls-position="right" style="width: 76px" />
              <el-checkbox v-model="config.autoStartDt" :disabled="running" :label="tr('自动STARTDT', 'Auto STARTDT')" />
              <el-checkbox v-model="config.autoGi" :disabled="running" :label="tr('自动总召', 'Auto GI')" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? tr('收起 APCI 参数', 'Hide APCI Params') : tr('展开 APCI/ASDU 参数', 'Show APCI/ASDU Params') }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="92px">
              <el-form-item label="k"><el-input-number v-model="config.k" :min="1" :max="32767" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item label="w"><el-input-number v-model="config.w" :min="1" :max="32767" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item label="t1(s)"><el-input-number v-model="config.t1" :min="1" :max="255" :disabled="running" style="width: 84px" /></el-form-item>
              <el-form-item label="t2(s)"><el-input-number v-model="config.t2" :min="1" :max="254" :disabled="running" style="width: 84px" /></el-form-item>
              <el-form-item label="t3(s)"><el-input-number v-model="config.t3" :min="1" :max="3600" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item :label="tr('周期总召', 'GI Cycle(s)')"><el-input-number v-model="config.periodicGiSec" :min="0" :max="3600" :placeholder="tr('秒(0关闭)', 'sec (0=off)')" style="width: 105px" /></el-form-item>
            </el-form>
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running: status.state === 'active', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size: 11px; color: var(--err)">
                {{ status.lastError }}
              </span>
              <span class="muted mono">N(S)={{ status.sendSeq }} N(R)={{ status.recvSeq }} {{ tr('未确认', 'Unacked') }}={{ status.unackedSent }}</span>
              <span class="muted mono">TX:<strong>{{ status.totalTx }}</strong> RX:<strong>{{ status.totalRx }}</strong> {{ tr('事件', 'Events') }}:<strong>{{ status.totalEvents }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button @click="onStartDT">STARTDT</el-button>
              <el-button @click="onStopDT">STOPDT</el-button>
              <el-button @click="onTestFR">TESTFR</el-button>
              <el-button type="primary" :icon="Search" @click="onGI">{{ tr('总召 (C_IC)', 'GI (C_IC)') }}</el-button>
              <el-button @click="onCI">{{ tr('计数召 (C_CI)', 'Counter GI (C_CI)') }}</el-button>
              <el-button @click="onClockSync">{{ tr('对时 (C_CS)', 'Clock Sync (C_CS)') }}</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
              <el-button @click="onClearStats">{{ tr('清零', 'Reset') }}</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted">{{ tr('汇总来自总召、计数量总召、读命令与突发上送的实时点值', 'Live values from GI, Counter GI, Read commands, and spontaneous reports') }}</span>
          <el-button :icon="Delete" @click="onClearPoints">{{ tr('清空点表', 'Clear Points') }}</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="points" height="100%" border stripe size="small" :empty-text="tr('连接并执行总召 (C_IC) 后显示子站点值', 'Connect and run GI (C_IC) to load points')">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column prop="typeName" :label="tr('ASDU 类型', 'ASDU Type')" min-width="180" class-name="mono" />
            <el-table-column prop="valueText" :label="tr('最新值', 'Latest Value')" min-width="220" class-name="mono" />
            <el-table-column prop="cot" label="COT" width="60" align="center" class-name="mono" />
            <el-table-column prop="timeText" :label="tr('CP56 时标', 'CP56 Timestamp')" width="168" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('接收时间', 'Received')" width="96" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Control Commands, Parameters, System & Raw APDU -->
    <el-tab-pane :label="tr('遥控 / 遥调 / 参数 / 原始APDU', 'Control / Setpoint / Params / Raw')" name="cmd">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('目标地址与模式（规范规定无时标 T45~51 与带时标 T58~64 二选一；C_BO 不支持 COT=8）', 'Target Address & Mode (T45–51 untimed vs T58–64 timed; C_BO has no COT=8)') }}</div>
          <el-form inline label-width="102px">
            <el-form-item :label="tr('公共地址CA', 'Common Addr')"><el-input-number v-model="cmdForm.ca" :min="1" :max="65534" style="width: 110px" /></el-form-item>
            <el-form-item :label="tr('信息体IOA', 'Object IOA')"><el-input-number v-model="cmdForm.ioa" :min="0" :max="16777215" style="width: 130px" /></el-form-item>
            <el-form-item :label="tr('S/E 模式', 'S/E Mode')"><el-switch v-model="cmdForm.selectExec" :active-text="tr('选择 (S=1)', 'Select (S=1)')" :inactive-text="tr('执行 (E=0)', 'Execute (E=0)')" /></el-form-item>
            <el-form-item :label="tr('CP56时标', 'CP56 Time')"><el-switch v-model="cmdForm.withTime" :active-text="tr('带时标', 'Timed')" :inactive-text="tr('无时标', 'Untimed')" /></el-form-item>
            <el-form-item><el-button :icon="Promotion" @click="onReadPoint">{{ tr('读点 (C_RD / T102)', 'Read (C_RD / T102)') }}</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="102px" style="margin-top: 4px">
            <el-form-item :label="tr('撤销类型', 'Deact Type')">
              <el-select v-model="cmdForm.deactType" style="width: 165px">
                <el-option :value="45" label="T45 C_SC_NA_1" />
                <el-option :value="46" label="T46 C_DC_NA_1" />
                <el-option :value="47" label="T47 C_RC_NA_1" />
                <el-option :value="48" label="T48 C_SE_NA_1" />
                <el-option :value="49" label="T49 C_SE_NB_1" />
                <el-option :value="50" label="T50 C_SE_NC_1" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button @click="onDeactivateCmd">{{ tr('撤销选择 (COT=8 DEACT)', 'Deactivate (COT=8)') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('开关 / 档位 / 比特串遥控（T45~47, T51 / 带时标 T58~60, T64）', 'Single / Double / Step / Bitstring Commands (T45–47, T51 / Timed T58–60, T64)') }}</div>
          <el-form inline label-width="102px">
            <el-form-item :label="tr('单点状态', 'Single State')"><el-switch v-model="cmdForm.scOn" :active-text="tr('合(1)', 'Close(1)')" :inactive-text="tr('分(0)', 'Open(0)')" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onSingleCmd">{{ tr('单点遥控', 'Single Cmd') }} ({{ cmdForm.withTime ? 'C_SC_TA_1 / T58' : 'C_SC_NA_1 / T45' }})</el-button></el-form-item>
            <el-form-item :label="tr('双点状态', 'Double State')">
              <el-select v-model="cmdForm.dcDpi" style="width: 118px">
                <el-option :value="1" :label="tr('1 — 分', '1 — Open')" />
                <el-option :value="2" :label="tr('2 — 合', '2 — Close')" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button type="warning" @click="onDoubleCmd">{{ tr('双点遥控', 'Double Cmd') }} ({{ cmdForm.withTime ? 'T59' : 'T46' }})</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="102px" style="margin-top: 6px">
            <el-form-item :label="tr('升降步', 'Reg Step')">
              <el-select v-model="cmdForm.rcDpi" style="width: 128px">
                <el-option :value="1" :label="tr('1 — 降一步', '1 — Lower')" />
                <el-option :value="2" :label="tr('2 — 升一步', '2 — Higher')" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button type="warning" @click="onRegulatingCmd">{{ tr('升降步', 'Step Cmd') }} ({{ cmdForm.withTime ? 'C_RC_TA_1 / T60' : 'C_RC_NA_1 / T47' }})</el-button></el-form-item>
            <el-form-item :label="tr('比特串Hex', 'Bitstring Hex')"><el-input v-model="cmdForm.boHex" class="mono" style="width: 120px" placeholder="000500A3" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onBitstringCmd">{{ tr('比特串', 'Bitstring') }} ({{ cmdForm.withTime ? 'C_BO_TA_1 / T64' : 'C_BO_NA_1 / T51' }})</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('设点遥调（T48~50 / 带时标 T61~63）', 'Setpoint Commands (T48–50 / Timed T61–63)') }}</div>
          <el-form inline label-width="102px">
            <el-form-item :label="tr('设点类型', 'Setpoint Type')">
              <el-select v-model="cmdForm.seType" style="width: 225px">
                <el-option :value="48" :label="cmdForm.withTime ? tr('C_SE_TA_1 / T61 (归一化)', 'C_SE_TA_1 / T61 (Norm)') : tr('C_SE_NA_1 / T48 (归一化)', 'C_SE_NA_1 / T48 (Norm)')" />
                <el-option :value="49" :label="cmdForm.withTime ? tr('C_SE_TB_1 / T62 (标度化)', 'C_SE_TB_1 / T62 (Scaled)') : tr('C_SE_NB_1 / T49 (标度化)', 'C_SE_NB_1 / T49 (Scaled)')" />
                <el-option :value="50" :label="cmdForm.withTime ? tr('C_SE_TC_1 / T63 (短浮点)', 'C_SE_TC_1 / T63 (Float)') : tr('C_SE_NC_1 / T50 (短浮点)', 'C_SE_NC_1 / T50 (Float)')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="cmdForm.seType === 49" :label="tr('整数值', 'Integer')"><el-input-number v-model="cmdForm.seInt" /></el-form-item>
            <el-form-item v-else :label="tr('浮点值', 'Float')"><el-input-number v-model="cmdForm.seFloat" :precision="3" :step="0.5" /></el-form-item>
            <el-form-item><el-button type="primary" @click="onSetpoint">{{ tr('发送设点命令', 'Send Setpoint') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('测量值参数加载与激活（T110~113）', 'Parameter Load & Activation (T110–113)') }}</div>
          <el-form inline label-width="92px">
            <el-form-item :label="tr('参数类型', 'Param Type')">
              <el-select v-model="cmdForm.pmType" style="width: 195px">
                <el-option :value="110" :label="tr('T110 P_ME_NA_1 (归一化)', 'T110 P_ME_NA_1 (Norm)')" />
                <el-option :value="111" :label="tr('T111 P_ME_NB_1 (标度化)', 'T111 P_ME_NB_1 (Scaled)')" />
                <el-option :value="112" :label="tr('T112 P_ME_NC_1 (短浮点)', 'T112 P_ME_NC_1 (Float)')" />
              </el-select>
            </el-form-item>
            <el-form-item label="KPA">
              <el-select v-model="cmdForm.pmKpa" style="width: 135px">
                <el-option :value="1" :label="tr('1 阈值', '1 Threshold')" />
                <el-option :value="2" :label="tr('2 平滑系数', '2 Smoothing')" />
                <el-option :value="3" :label="tr('3 下限', '3 Low Limit')" />
                <el-option :value="4" :label="tr('4 上限', '4 High Limit')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="cmdForm.pmType === 111" :label="tr('整数值', 'Integer')"><el-input-number v-model="cmdForm.pmInt" style="width: 110px" /></el-form-item>
            <el-form-item v-else :label="tr('浮点值', 'Float')"><el-input-number v-model="cmdForm.pmFloat" :precision="4" :step="0.1" style="width: 120px" /></el-form-item>
            <el-form-item><el-checkbox v-model="cmdForm.pmLpc" label="LPC" /><el-checkbox v-model="cmdForm.pmPop" :label="tr('POP(未启用)', 'POP (off)')" /></el-form-item>
            <el-form-item><el-button type="primary" @click="onSendParam">{{ tr('发送 P_ME', 'Send P_ME') }}</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="92px" style="margin-top: 6px">
            <el-form-item label="QPA">
              <el-select v-model="cmdForm.paQpa" style="width: 195px">
                <el-option :value="1" :label="tr('1 启/停已加载参数', '1 Act/Deact loaded')" />
                <el-option :value="2" :label="tr('2 启/停指定对象参数', '2 Act/Deact object')" />
                <el-option :value="3" :label="tr('3 持久激活参数', '3 Persistent activate')" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="success" @click="onActivateParam(false)">{{ tr('激活参数 (P_AC / T113)', 'Activate (P_AC / T113)') }}</el-button>
              <el-button @click="onActivateParam(true)">{{ tr('停止激活 (COT=8)', 'Deactivate (COT=8)') }}</el-button>
            </el-form-item>
            <span class="muted" style="font-size: 12px">{{ tr('IOA=0 表示作用于该 CA 下全部参数', 'IOA=0 targets all parameters under this CA') }}</span>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('系统命令与日志查询（T100, T101, T104~107, T127）', 'System Commands & Log Query (T100, T101, T104–107, T127)') }}</div>
          <el-form inline label-width="82px">
            <el-form-item label="QOI">
              <el-input-number v-model="cmdForm.qoi" :min="20" :max="36" style="width: 90px" />
              <el-button style="margin-left: 6px" @click="onGI">{{ tr('召唤 (T100)', 'GI (T100)') }}</el-button>
            </el-form-item>
            <el-form-item label="RQT/FRZ">
              <el-select v-model="cmdForm.ciRqt" style="width: 102px">
                <el-option :value="5" :label="tr('5 通用', '5 General')" />
                <el-option :value="1" :label="tr('1 组1', '1 Group 1')" />
                <el-option :value="2" :label="tr('2 组2', '2 Group 2')" />
                <el-option :value="3" :label="tr('3 组3', '3 Group 3')" />
                <el-option :value="4" :label="tr('4 组4', '4 Group 4')" />
              </el-select>
              <el-select v-model="cmdForm.ciFrz" style="width: 132px; margin-left: 4px">
                <el-option :value="0" :label="tr('0 读不冻结', '0 Read no freeze')" />
                <el-option :value="1" :label="tr('1 冻结不复位', '1 Freeze no reset')" />
                <el-option :value="2" :label="tr('2 冻结并复位', '2 Freeze & reset')" />
                <el-option :value="3" :label="tr('3 仅复位', '3 Reset only')" />
              </el-select>
              <el-button style="margin-left: 6px" @click="onCI">{{ tr('计数召 (T101)', 'Counter GI (T101)') }}</el-button>
            </el-form-item>
          </el-form>
          <el-form inline label-width="82px" style="margin-top: 6px">
            <el-form-item label="TSC Hex"><el-input v-model="cmdForm.tscHex" class="mono" style="width: 90px" /></el-form-item>
            <el-form-item>
              <el-button @click="onTestCmd">{{ tr('测试 T104 [101遗留]', 'Test T104 [101 legacy]') }}</el-button>
              <el-button type="primary" @click="onTestCmdTime">{{ tr('带时标测试 (T107)', 'Timed Test (T107)') }}</el-button>
            </el-form-item>
            <el-form-item label="QRP">
              <el-select v-model="cmdForm.qrp" style="width: 122px">
                <el-option :value="1" :label="tr('1 总复位', '1 General reset')" />
                <el-option :value="2" :label="tr('2 清SOE缓存', '2 Clear SOE')" />
              </el-select>
              <el-button style="margin-left: 6px" @click="onResetProc">{{ tr('复位 (T105)', 'Reset (T105)') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('延时ms', 'Delay(ms)')">
              <el-input-number v-model="cmdForm.delayMs" :min="0" :max="65535" style="width: 100px" />
              <el-button style="margin-left: 6px" @click="onDelayAcq">{{ tr('延时 T106 [101遗留]', 'Delay T106 [101 legacy]') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('日志NOF', 'Log NOF')">
              <el-input-number v-model="cmdForm.logNof" :min="1" :max="65535" style="width: 96px" />
              <el-button style="margin-left: 6px" @click="onQueryLog">{{ tr('查询日志 (T127)', 'Query Log (T127)') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('自定义原始 APDU (Hex)', 'Custom Raw APDU (Hex)') }}</div>
          <div style="display: flex; gap: 8px; align-items: center">
            <el-input v-model="cmdForm.rawHex" class="mono" style="flex: 1" :placeholder="tr('例如 68 04 43 00 00 00', 'e.g. 68 04 43 00 00 00')" />
            <el-button @click="onSendRaw">{{ tr('发送 Raw', 'Send Raw') }}</el-button>
          </div>
          <div v-if="lastRaw" class="hex-box" style="margin-top: 6px; font-size: 11px">{{ lastRaw }}</div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: File Services -->
    <el-tab-pane :label="tr(`文件服务 (${remoteFiles.length})`, `File Services (${remoteFiles.length})`)" name="files">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button type="primary" :icon="Search" :loading="fileBusy" @click="onBrowseFiles">{{ tr('查询目录 (F_SC / F_DR_TA_1)', 'List Dir (F_SC / F_DR_TA_1)') }}</el-button>
            <span class="muted" style="font-size: 12px">{{ tr('按 IEC 60870-5-104 类型 120–126 (COT=13) 实现，段长自动 ≤236B，含 CHS 累加和校验', 'Implements IEC 60870-5-104 types 120–126 (COT=13), segment size ≤236B with CHS checksum') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 8px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">{{ tr('选择本地文件', 'Choose Local File') }}</el-button>
            <el-input v-model="uploadLocalPath" :placeholder="tr('本地文件路径', 'Local file path')" class="mono" style="flex: 1; min-width: 200px" readonly />
            <span class="muted">NOF:</span>
            <el-input-number v-model="uploadNOF" :min="1" :max="65535" controls-position="right" style="width: 110px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">{{ tr('上传到子站', 'Upload to Server') }}</el-button>
          </div>
        </div>

        <el-alert v-if="lastFileResult" type="success" :closable="true" @close="lastFileResult = null">
          <template #title>
            <span class="mono">
              {{ lastFileResult.kind }} {{ tr('成功:', 'OK:') }} NOF={{ lastFileResult.nof }} — {{ formatFileSize(lastFileResult.bytes) }}
              ({{ lastFileResult.segments }} {{ tr('段', 'segs') }}) · {{ tr('耗时', 'RTT') }} {{ (lastFileResult.latencyMs ?? 0).toFixed(1) }} ms
            </span>
          </template>
        </el-alert>
        <el-progress
          v-if="fileBusy && fileProgress && fileProgress.total > 0"
          :percentage="Math.min(100, Math.round((fileProgress.bytes / fileProgress.total) * 100))"
          :stroke-width="10"
        />

        <div class="table-scroll">
          <el-table :data="remoteFiles" height="100%" border stripe size="small" :empty-text="tr('连接并点击“查询目录”显示子站文件', 'Connect and click List Dir to view server files')">
            <el-table-column prop="nof" label="NOF" width="82" align="center" class-name="mono" />
            <el-table-column :label="tr('大小', 'Size')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" :label="tr('创建时间 (CP56Time2a)', 'Created (CP56Time2a)')" min-width="190" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="155" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadFile(row)">{{ tr('下载', 'Download') }}</el-button>
                <el-button link type="danger" :disabled="fileBusy" @click="onDeleteRemoteFile(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Periodic Polling -->
    <el-tab-pane :label="tr(`周期轮询 (${polls.length})`, `Polling (${polls.length})`)" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">{{ tr('新增任务', 'Add Task') }}</el-button>
          <el-button type="primary" @click="savePolls">{{ tr('保存并生效', 'Save & Apply') }}</el-button>
          <el-button @click="setAllPolls(true)">{{ tr('全部启用', 'Enable All') }}</el-button>
          <el-button @click="setAllPolls(false)">{{ tr('全部暂停', 'Pause All') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">{{ tr('导入JSON', 'Import JSON') }}</el-button>
          <el-button :icon="Download" @click="exportPolls">{{ tr('导出JSON', 'Export JSON') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" :empty-text="tr('暂无轮询任务，可点击“新增任务”定时执行总召/读点/对时/心跳', 'No poll tasks yet. Click Add Task to schedule GI/Read/Clock/TESTFR.')">
          <el-table-column :label="tr('启用', 'On')" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名', 'Name')" width="115">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column :label="tr('动作', 'Action')" width="155">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="gi" :label="tr('总召唤 (C_IC)', 'GI (C_IC)')" />
                <el-option value="ci" :label="tr('计数召 (C_CI)', 'Counter GI (C_CI)')" />
                <el-option value="read" :label="tr('读点 (C_RD)', 'Read (C_RD)')" />
                <el-option value="clock" :label="tr('对时 (C_CS)', 'Clock Sync (C_CS)')" />
                <el-option value="test" :label="tr('测试 (C_TS)', 'Test (C_TS)')" />
                <el-option value="test_fr" :label="tr('心跳 (TESTFR)', 'Heartbeat (TESTFR)')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="CA" width="76">
            <template #default="{ row }"><el-input-number v-model="row.ca" :min="1" :max="65534" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('IOA (读点)', 'IOA (Read)')" width="100">
            <template #default="{ row }"><el-input-number v-model="row.ioa" :min="0" :max="16777215" :disabled="row.action !== 'read'" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="3600000" :step="500" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('成功/错误', 'OK / Err')" width="84" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'RTT')" width="68" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; overflow-wrap: anywhere; line-height: 1.45">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ row.lastValue || '-' }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="polls.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 5: SOE / Spontaneous Events -->
    <el-tab-pane :label="tr(`变位事件与 SOE (${events.length})`, `Events & SOE (${events.length})`)" name="events">
      <div class="toolbar">
        <span class="muted">{{ tr('记录初始化结束、突发变位 (SOE)、命令确认/终止与否定应答', 'Logs End-of-Init, spontaneous SOE, command confirms/terminations, and negative acks') }}</span>
        <el-button :icon="Delete" @click="onClearEvents">{{ tr('清空事件', 'Clear Events') }}</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="events" height="100%" border stripe size="small" :empty-text="tr('暂无事件记录', 'No events yet')">
          <el-table-column prop="time" :label="tr('接收时间', 'Received')" width="96" class-name="mono" />
          <el-table-column prop="typeName" :label="tr('类型', 'Type')" min-width="160" class-name="mono" />
          <el-table-column prop="ca" label="CA" width="54" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="76" align="right" class-name="mono" />
          <el-table-column label="COT" width="130">
            <template #default="{ row }">
              <el-tag size="small" :type="row.negative || row.cot >= 44 ? 'danger' : 'info'">{{ row.cotName }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="detail" :label="tr('详情', 'Details')" min-width="220" class-name="mono" />
          <el-table-column prop="timeTag" :label="tr('时标', 'Timestamp')" width="160" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
