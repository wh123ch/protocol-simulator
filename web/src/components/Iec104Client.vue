<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Promotion, Search, Delete, Download, Upload, FolderOpened, Plus } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, saveTextFile, openTextFile, formatError } from '../api'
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
    case 'active': return '已激活 (STARTDT)'
    case 'connected': return '已连接 (未激活)'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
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
    ElMessage.error(`加载 IEC 104 客户端状态失败: ${formatError(e)}`)
  }
}

function requireConnected() {
  if (status.state !== 'connected' && status.state !== 'active') {
    ElMessage.warning('请先点击右上角“启动连接”建立 IEC 104 连接')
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

const onStartDT = () => runCmd('start_dt', {}, '已发送 STARTDT act')
const onStopDT = () => runCmd('stop_dt', {}, '已发送 STOPDT act')
const onTestFR = () => runCmd('test_fr', {}, '已发送 TESTFR act')
const onGI = () => runCmd('general_interrogation', { ca: config.commonAddress, qoi: cmdForm.qoi }, `已发送召唤 C_IC_NA_1 (QOI=${cmdForm.qoi})`)
const onCI = () => {
  const qcc = (cmdForm.ciRqt & 0x3F) | ((cmdForm.ciFrz & 0x03) << 6)
  return runCmd('counter_interrogation', { ca: config.commonAddress, qcc }, `已发送计数召 C_CI_NA_1 (QCC=0x${qcc.toString(16).toUpperCase()})`)
}
const onClockSync = () => runCmd('clock_sync', { ca: config.commonAddress, timeMs: Date.now() }, '已发送时钟同步 C_CS_NA_1')
const onTestCmd = () => runCmd('test_command', { ca: config.commonAddress, tsc: parseHexU32(cmdForm.tscHex) & 0xFFFF }, '已发送测试命令 C_TS_NA_1 (T104)')
const onTestCmdTime = () => runCmd('test_command_time', { ca: config.commonAddress, tsc: parseHexU32(cmdForm.tscHex) & 0xFFFF, timeMs: Date.now() }, '已发送带时标测试 C_TS_TA_1 (T107)')
const onDelayAcq = () => runCmd('delay_acquisition', { ca: cmdForm.ca, elapsedMs: cmdForm.delayMs }, `已发送延时获得 C_CD_NA_1 (${cmdForm.delayMs}ms)`)
const onResetProc = () => runCmd('reset_process', { ca: config.commonAddress, qrp: cmdForm.qrp }, `已发送复位进程 C_RP_NA_1 (QRP=${cmdForm.qrp})`)
const onReadPoint = () => runCmd('read_point', { ca: cmdForm.ca, ioa: cmdForm.ioa }, `已发送读命令 IOA=${cmdForm.ioa}`)
const onSingleCmd = () => runCmd('single_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, on: cmdForm.scOn, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, `已发送单点遥控 ${cmdForm.withTime ? 'C_SC_TA_1 (T58)' : 'C_SC_NA_1 (T45)'}`)
const onDoubleCmd = () => runCmd('double_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, dpi: cmdForm.dcDpi, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, `已发送双点遥控 ${cmdForm.withTime ? 'C_DC_TA_1 (T59)' : 'C_DC_NA_1 (T46)'}`)
const onRegulatingCmd = () => runCmd('regulating_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, dpi: cmdForm.rcDpi, selectExec: cmdForm.selectExec, qu: cmdForm.qu, withTime: cmdForm.withTime }, `已发送升降步命令 ${cmdForm.withTime ? 'C_RC_TA_1 (T60)' : 'C_RC_NA_1 (T47)'}`)
const onBitstringCmd = () => runCmd('bitstring_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, uintVal: parseHexU32(cmdForm.boHex), withTime: cmdForm.withTime }, `已发送比特串命令 ${cmdForm.withTime ? 'C_BO_TA_1 (T64)' : 'C_BO_NA_1 (T51)'}`)
const onSetpoint = () => runCmd('setpoint', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.seType, floatVal: cmdForm.seFloat, intVal: cmdForm.seInt, selectExec: cmdForm.selectExec, ql: 0, withTime: cmdForm.withTime }, '已发送设点命令')
const onDeactivateCmd = () => runCmd('deactivate_command', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.deactType, on: cmdForm.scOn, dpi: cmdForm.dcDpi, floatVal: cmdForm.seFloat, intVal: cmdForm.seInt }, `已发送停止激活 COT=8 (T${cmdForm.deactType})`)
const onSendParam = () => {
  const qpm = (cmdForm.pmKpa & 0x3F) | (cmdForm.pmLpc ? 0x40 : 0) | (cmdForm.pmPop ? 0x80 : 0)
  return runCmd('send_parameter', { ca: cmdForm.ca, ioa: cmdForm.ioa, typeId: cmdForm.pmType, floatVal: cmdForm.pmFloat, intVal: cmdForm.pmInt, qpm }, `已发送参数命令 T${cmdForm.pmType} (QPM=0x${qpm.toString(16).toUpperCase()})`)
}
const onActivateParam = (deact = false) => runCmd('activate_parameter', { ca: cmdForm.ca, ioa: cmdForm.ioa, qpa: cmdForm.paQpa, deact }, `已发送 P_AC_NA_1 (T113) ${deact ? '停止激活' : '激活'}`)
const onQueryLog = () => runCmd('query_log', { ca: cmdForm.ca, nof: cmdForm.logNof, startMs: Date.now() - 3600_000, stopMs: Date.now() }, `已发送查询日志 F_SC_NB_1 (T127, NOF=${cmdForm.logNof})`)
const onSendRaw = () => runCmd('send_raw', { hex: cmdForm.rawHex }, '已发送原始 APDU')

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
    name: `轮询${polls.value.length + 1}`,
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
    ElMessage.success('IEC104 轮询任务已保存并生效')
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
  if (saved) ElMessage.success(`已导出到 ${saved}`)
}

async function importPolls() {
  try {
    const text = await openTextFile('导入 IEC104 轮询任务 JSON', '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success('已导入 IEC104 轮询任务')
  } catch (e) {
    ElMessage.error(`导入失败: ${formatError(e)}`)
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
    ElMessage.success(`查询到 ${remoteFiles.value.length} 个文件`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onPickUploadFile() {
  try {
    const chosen = await pickOpenFile('选择要通过 IEC 104 上传的本地文件', '*.*')
    if (chosen) uploadLocalPath.value = chosen
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onUploadFile() {
  if (!requireConnected()) return
  if (!uploadLocalPath.value.trim()) {
    ElMessage.warning('请先选择本地文件')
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
    lastFileResult.value = { kind: '上传 (F_FR/SR/SG/LS/AF)', ...res }
    ElMessage.success(`上传成功: NOF=${res.nof} (${formatFileSize(res.bytes)})`)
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
    lastFileResult.value = { kind: '下载 (Select/Req/Seg/LS/AF)', ...res }
    ElMessage.success(`下载成功: NOF=${row.nof} (${formatFileSize(res.bytes)})`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    fileBusy.value = false
  }
}

async function onDeleteRemoteFile(row) {
  if (!requireConnected()) return
  try {
    await ElMessageBox.confirm(`确认删除子站文件 NOF=${row.nof}？`, '确认', { type: 'warning' })
    await invoke('delete_file', { ca: config.commonAddress, nof: row.nof })
    ElMessage.success(`已删除 NOF=${row.nof}`)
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
    <el-tab-pane :label="`连接与实时点表 (${points.length})`" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">子站IP</span><el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
              <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 86px" />
              <span class="muted">CA</span><el-input-number v-model="config.commonAddress" :min="1" :max="65534" controls-position="right" style="width: 76px" />
              <el-checkbox v-model="config.autoStartDt" :disabled="running" label="自动STARTDT" />
              <el-checkbox v-model="config.autoGi" :disabled="running" label="自动总召" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? '收起 APCI 参数' : '展开 APCI/ASDU 参数' }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="64px">
              <el-form-item label="k"><el-input-number v-model="config.k" :min="1" :max="32767" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item label="w"><el-input-number v-model="config.w" :min="1" :max="32767" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item label="t1(s)"><el-input-number v-model="config.t1" :min="1" :max="255" :disabled="running" style="width: 84px" /></el-form-item>
              <el-form-item label="t2(s)"><el-input-number v-model="config.t2" :min="1" :max="254" :disabled="running" style="width: 84px" /></el-form-item>
              <el-form-item label="t3(s)"><el-input-number v-model="config.t3" :min="1" :max="3600" :disabled="running" style="width: 90px" /></el-form-item>
              <el-form-item label="周期总召"><el-input-number v-model="config.periodicGiSec" :min="0" :max="3600" placeholder="秒(0关闭)" style="width: 100px" /></el-form-item>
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
              <span class="muted mono">N(S)={{ status.sendSeq }} N(R)={{ status.recvSeq }} 未确认={{ status.unackedSent }}</span>
              <span class="muted mono">TX:<strong>{{ status.totalTx }}</strong> RX:<strong>{{ status.totalRx }}</strong> 事件:<strong>{{ status.totalEvents }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button @click="onStartDT">STARTDT</el-button>
              <el-button @click="onStopDT">STOPDT</el-button>
              <el-button @click="onTestFR">TESTFR</el-button>
              <el-button type="primary" :icon="Search" @click="onGI">总召 (C_IC)</el-button>
              <el-button @click="onCI">计数召 (C_CI)</el-button>
              <el-button @click="onClockSync">对时 (C_CS)</el-button>
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
              <el-button @click="onClearStats">清零</el-button>
            </div>
          </div>
        </div>

        <div class="toolbar" style="margin-bottom: 0">
          <span class="muted">汇总来自总召、计数量总召、读命令与突发上送的实时点值</span>
          <el-button :icon="Delete" @click="onClearPoints">清空点表</el-button>
        </div>
        <div class="table-scroll">
          <el-table :data="points" height="100%" border stripe size="small" empty-text="连接并执行总召 (C_IC) 后显示子站点值">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column prop="typeName" label="ASDU 类型" min-width="180" class-name="mono" />
            <el-table-column prop="valueText" label="最新值" min-width="220" class-name="mono" />
            <el-table-column prop="cot" label="COT" width="60" align="center" class-name="mono" />
            <el-table-column prop="timeText" label="CP56 时标" width="168" class-name="mono" />
            <el-table-column prop="updatedAt" label="接收时间" width="96" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Control Commands, Parameters, System & Raw APDU -->
    <el-tab-pane label="遥控 / 遥调 / 参数 / 原始APDU" name="cmd">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">目标地址与模式（规范规定无时标 T45~51 与带时标 T58~64 二选一；C_BO 不支持 COT=8）</div>
          <el-form inline label-width="80px">
            <el-form-item label="公共地址CA"><el-input-number v-model="cmdForm.ca" :min="1" :max="65534" style="width: 110px" /></el-form-item>
            <el-form-item label="信息体IOA"><el-input-number v-model="cmdForm.ioa" :min="0" :max="16777215" style="width: 130px" /></el-form-item>
            <el-form-item label="S/E 模式"><el-switch v-model="cmdForm.selectExec" active-text="选择 (S=1)" inactive-text="执行 (E=0)" /></el-form-item>
            <el-form-item label="CP56时标"><el-switch v-model="cmdForm.withTime" active-text="带时标" inactive-text="无时标" /></el-form-item>
            <el-form-item><el-button :icon="Promotion" @click="onReadPoint">读点 (C_RD / T102)</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="80px" style="margin-top: 4px">
            <el-form-item label="撤销类型">
              <el-select v-model="cmdForm.deactType" style="width: 165px">
                <el-option :value="45" label="T45 C_SC_NA_1" />
                <el-option :value="46" label="T46 C_DC_NA_1" />
                <el-option :value="47" label="T47 C_RC_NA_1" />
                <el-option :value="48" label="T48 C_SE_NA_1" />
                <el-option :value="49" label="T49 C_SE_NB_1" />
                <el-option :value="50" label="T50 C_SE_NC_1" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button @click="onDeactivateCmd">撤销选择 (COT=8 DEACT)</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">开关 / 档位 / 比特串遥控（T45~47, T51 / 带时标 T58~60, T64）</div>
          <el-form inline label-width="80px">
            <el-form-item label="单点状态"><el-switch v-model="cmdForm.scOn" active-text="合(1)" inactive-text="分(0)" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onSingleCmd">单点遥控 ({{ cmdForm.withTime ? 'C_SC_TA_1 / T58' : 'C_SC_NA_1 / T45' }})</el-button></el-form-item>
            <el-form-item label="双点状态">
              <el-select v-model="cmdForm.dcDpi" style="width: 112px">
                <el-option :value="1" label="1 — 分" />
                <el-option :value="2" label="2 — 合" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button type="warning" @click="onDoubleCmd">双点遥控 ({{ cmdForm.withTime ? 'T59' : 'T46' }})</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="80px" style="margin-top: 6px">
            <el-form-item label="升降步">
              <el-select v-model="cmdForm.rcDpi" style="width: 112px">
                <el-option :value="1" label="1 — 降一步" />
                <el-option :value="2" label="2 — 升一步" />
              </el-select>
            </el-form-item>
            <el-form-item><el-button type="warning" @click="onRegulatingCmd">升降步 ({{ cmdForm.withTime ? 'C_RC_TA_1 / T60' : 'C_RC_NA_1 / T47' }})</el-button></el-form-item>
            <el-form-item label="比特串Hex"><el-input v-model="cmdForm.boHex" class="mono" style="width: 120px" placeholder="000500A3" /></el-form-item>
            <el-form-item><el-button type="warning" @click="onBitstringCmd">比特串 ({{ cmdForm.withTime ? 'C_BO_TA_1 / T64' : 'C_BO_NA_1 / T51' }})</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">设点遥调（T48~50 / 带时标 T61~63）</div>
          <el-form inline label-width="80px">
            <el-form-item label="设点类型">
              <el-select v-model="cmdForm.seType" style="width: 215px">
                <el-option :value="48" :label="cmdForm.withTime ? 'C_SE_TA_1 / T61 (归一化)' : 'C_SE_NA_1 / T48 (归一化)'" />
                <el-option :value="49" :label="cmdForm.withTime ? 'C_SE_TB_1 / T62 (标度化)' : 'C_SE_NB_1 / T49 (标度化)'" />
                <el-option :value="50" :label="cmdForm.withTime ? 'C_SE_TC_1 / T63 (短浮点)' : 'C_SE_NC_1 / T50 (短浮点)'" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="cmdForm.seType === 49" label="整数值"><el-input-number v-model="cmdForm.seInt" /></el-form-item>
            <el-form-item v-else label="浮点值"><el-input-number v-model="cmdForm.seFloat" :precision="3" :step="0.5" /></el-form-item>
            <el-form-item><el-button type="primary" @click="onSetpoint">发送设点命令</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">测量值参数加载与激活（T110~113）</div>
          <el-form inline label-width="72px">
            <el-form-item label="参数类型">
              <el-select v-model="cmdForm.pmType" style="width: 175px">
                <el-option :value="110" label="T110 P_ME_NA_1 (归一化)" />
                <el-option :value="111" label="T111 P_ME_NB_1 (标度化)" />
                <el-option :value="112" label="T112 P_ME_NC_1 (短浮点)" />
              </el-select>
            </el-form-item>
            <el-form-item label="KPA">
              <el-select v-model="cmdForm.pmKpa" style="width: 120px">
                <el-option :value="1" label="1 阈值" />
                <el-option :value="2" label="2 平滑系数" />
                <el-option :value="3" label="3 下限" />
                <el-option :value="4" label="4 上限" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="cmdForm.pmType === 111" label="整数值"><el-input-number v-model="cmdForm.pmInt" style="width: 110px" /></el-form-item>
            <el-form-item v-else label="浮点值"><el-input-number v-model="cmdForm.pmFloat" :precision="4" :step="0.1" style="width: 120px" /></el-form-item>
            <el-form-item><el-checkbox v-model="cmdForm.pmLpc" label="LPC" /><el-checkbox v-model="cmdForm.pmPop" label="POP(未启用)" /></el-form-item>
            <el-form-item><el-button type="primary" @click="onSendParam">发送 P_ME</el-button></el-form-item>
          </el-form>
          <el-form inline label-width="72px" style="margin-top: 6px">
            <el-form-item label="QPA">
              <el-select v-model="cmdForm.paQpa" style="width: 175px">
                <el-option :value="1" label="1 启/停已加载参数" />
                <el-option :value="2" label="2 启/停指定对象参数" />
                <el-option :value="3" label="3 持久激活参数" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="success" @click="onActivateParam(false)">激活参数 (P_AC / T113)</el-button>
              <el-button @click="onActivateParam(true)">停止激活 (COT=8)</el-button>
            </el-form-item>
            <span class="muted" style="font-size: 12px">IOA=0 表示作用于该 CA 下全部参数</span>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">系统命令与日志查询（T100, T101, T104~107, T127）</div>
          <el-form inline label-width="64px">
            <el-form-item label="QOI">
              <el-input-number v-model="cmdForm.qoi" :min="20" :max="36" style="width: 90px" />
              <el-button style="margin-left: 6px" @click="onGI">召唤 (T100)</el-button>
            </el-form-item>
            <el-form-item label="RQT/FRZ">
              <el-select v-model="cmdForm.ciRqt" style="width: 96px">
                <el-option :value="5" label="5 通用" />
                <el-option :value="1" label="1 组1" />
                <el-option :value="2" label="2 组2" />
                <el-option :value="3" label="3 组3" />
                <el-option :value="4" label="4 组4" />
              </el-select>
              <el-select v-model="cmdForm.ciFrz" style="width: 112px; margin-left: 4px">
                <el-option :value="0" label="0 读不冻结" />
                <el-option :value="1" label="1 冻结不复位" />
                <el-option :value="2" label="2 冻结并复位" />
                <el-option :value="3" label="3 仅复位" />
              </el-select>
              <el-button style="margin-left: 6px" @click="onCI">计数召 (T101)</el-button>
            </el-form-item>
          </el-form>
          <el-form inline label-width="64px" style="margin-top: 6px">
            <el-form-item label="TSC Hex"><el-input v-model="cmdForm.tscHex" class="mono" style="width: 90px" /></el-form-item>
            <el-form-item>
              <el-button @click="onTestCmd">测试 T104 [101遗留]</el-button>
              <el-button type="primary" @click="onTestCmdTime">带时标测试 (T107)</el-button>
            </el-form-item>
            <el-form-item label="QRP">
              <el-select v-model="cmdForm.qrp" style="width: 110px">
                <el-option :value="1" label="1 总复位" />
                <el-option :value="2" label="2 清SOE缓存" />
              </el-select>
              <el-button style="margin-left: 6px" @click="onResetProc">复位 (T105)</el-button>
            </el-form-item>
            <el-form-item label="延时ms">
              <el-input-number v-model="cmdForm.delayMs" :min="0" :max="65535" style="width: 100px" />
              <el-button style="margin-left: 6px" @click="onDelayAcq">延时 T106 [101遗留]</el-button>
            </el-form-item>
            <el-form-item label="日志NOF">
              <el-input-number v-model="cmdForm.logNof" :min="1" :max="65535" style="width: 96px" />
              <el-button style="margin-left: 6px" @click="onQueryLog">查询日志 (T127)</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">自定义原始 APDU (Hex)</div>
          <div style="display: flex; gap: 8px; align-items: center">
            <el-input v-model="cmdForm.rawHex" class="mono" style="flex: 1" placeholder="例如 68 04 43 00 00 00" />
            <el-button @click="onSendRaw">发送 Raw</el-button>
          </div>
          <div v-if="lastRaw" class="hex-box" style="margin-top: 6px; font-size: 11px">{{ lastRaw }}</div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: File Services -->
    <el-tab-pane :label="`文件服务 (${remoteFiles.length})`" name="files">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <el-button type="primary" :icon="Search" :loading="fileBusy" @click="onBrowseFiles">查询目录 (F_SC / F_DR_TA_1)</el-button>
            <span class="muted" style="font-size: 12px">按 IEC 60870-5-104 类型 120–126 (COT=13) 实现，段长自动 ≤236B，含 CHS 累加和校验</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 8px; border-top: 1px dashed var(--border)">
            <el-button :icon="FolderOpened" @click="onPickUploadFile">选择本地文件</el-button>
            <el-input v-model="uploadLocalPath" placeholder="本地文件路径" class="mono" style="flex: 1; min-width: 200px" readonly />
            <span class="muted">NOF:</span>
            <el-input-number v-model="uploadNOF" :min="1" :max="65535" controls-position="right" style="width: 110px" />
            <el-button type="warning" :icon="Upload" :loading="fileBusy" @click="onUploadFile">上传到子站</el-button>
          </div>
        </div>

        <el-alert v-if="lastFileResult" type="success" :closable="true" @close="lastFileResult = null">
          <template #title>
            <span class="mono">
              {{ lastFileResult.kind }} 成功: NOF={{ lastFileResult.nof }} — {{ formatFileSize(lastFileResult.bytes) }}
              ({{ lastFileResult.segments }} 段) · 耗时 {{ (lastFileResult.latencyMs ?? 0).toFixed(1) }} ms
            </span>
          </template>
        </el-alert>
        <el-progress
          v-if="fileBusy && fileProgress && fileProgress.total > 0"
          :percentage="Math.min(100, Math.round((fileProgress.bytes / fileProgress.total) * 100))"
          :stroke-width="10"
        />

        <div class="table-scroll">
          <el-table :data="remoteFiles" height="100%" border stripe size="small" empty-text="连接并点击“查询目录”显示子站文件">
            <el-table-column prop="nof" label="NOF" width="82" align="center" class-name="mono" />
            <el-table-column label="大小" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" label="创建时间 (CP56Time2a)" min-width="190" class-name="mono" />
            <el-table-column label="操作" width="140" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" :disabled="fileBusy" @click="onDownloadFile(row)">下载</el-button>
                <el-button link type="danger" :disabled="fileBusy" @click="onDeleteRemoteFile(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Periodic Polling -->
    <el-tab-pane :label="`周期轮询 (${polls.length})`" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">新增任务</el-button>
          <el-button type="primary" @click="savePolls">保存并生效</el-button>
          <el-button @click="setAllPolls(true)">全部启用</el-button>
          <el-button @click="setAllPolls(false)">全部暂停</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">导入JSON</el-button>
          <el-button :icon="Download" @click="exportPolls">导出JSON</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" empty-text="暂无轮询任务，可点击“新增任务”定时执行总召/读点/对时/心跳">
          <el-table-column label="启用" width="56" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column label="任务名" width="115">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column label="动作" width="145">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="gi" label="总召唤 (C_IC)" />
                <el-option value="ci" label="计数召 (C_CI)" />
                <el-option value="read" label="读点 (C_RD)" />
                <el-option value="clock" label="对时 (C_CS)" />
                <el-option value="test" label="测试 (C_TS)" />
                <el-option value="test_fr" label="心跳 (TESTFR)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="CA" width="76">
            <template #default="{ row }"><el-input-number v-model="row.ca" :min="1" :max="65534" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="IOA (读点)" width="96">
            <template #default="{ row }"><el-input-number v-model="row.ioa" :min="0" :max="16777215" :disabled="row.action !== 'read'" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="周期(ms)" width="96">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="3600000" :step="500" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="成功/错误" width="84" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column label="延时" width="68" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column label="最新值 / 错误" min-width="220" class-name="mono">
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
    <el-tab-pane :label="`变位事件与 SOE (${events.length})`" name="events">
      <div class="toolbar">
        <span class="muted">记录初始化结束、突发变位 (SOE)、命令确认/终止与否定应答</span>
        <el-button :icon="Delete" @click="onClearEvents">清空事件</el-button>
      </div>
      <div class="table-scroll">
        <el-table :data="events" height="100%" border stripe size="small" empty-text="暂无事件记录">
          <el-table-column prop="time" label="接收时间" width="96" class-name="mono" />
          <el-table-column prop="typeName" label="类型" min-width="160" class-name="mono" />
          <el-table-column prop="ca" label="CA" width="54" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="76" align="right" class-name="mono" />
          <el-table-column label="COT" width="130">
            <template #default="{ row }">
              <el-tag size="small" :type="row.negative || row.cot >= 44 ? 'danger' : 'info'">{{ row.cotName }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="detail" label="详情" min-width="220" class-name="mono" />
          <el-table-column prop="timeTag" label="时标" width="160" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
