<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Refresh, Plus, Delete, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('cmd')

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  linkMode: 'unbalanced',
  linkAddrLen: 1,
  linkAddr: 1,
  ownLinkAddr: 0,
  useSingleCharAck: true,
  ackTimeoutMs: 1000,
  repeatTimeoutMs: 3000,
  pollIntervalMs: 1000,
  autoInitLink: true,
  autoGi: false,
  commonAddress: 1,
  appParams: { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0 },
})

const status = reactive({ state: 'stopped', connected: false, linkReady: false, portName: '', acdPending: false, lastError: '', totalTx: 0, totalRx: 0, totalErr: 0, totalEvents: 0 })
const points = ref([])
const events = ref([])
const files = ref([])
const polls = ref([])

const cmd = reactive({
  ca: 1,
  qoi: 20,
  qcc: 5,
  ioa: 1,
  tscHex: '55AA',
  delayMs: 120,
  qrp: 1,
  ctrlType: 45,
  boolVal: true,
  dpi: 2,
  floatVal: 100.0,
  intVal: 5,
  selectExec: false,
  deact: false,
  rawHex: '10 49 01 4A 16',
})

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    linkAddrLen: Number(config.linkAddrLen),
    linkAddr: Number(config.linkAddr) || 0,
    ownLinkAddr: Number(config.ownLinkAddr) || 0,
    pollIntervalMs: Number(config.pollIntervalMs) || 0,
    commonAddress: Number(config.commonAddress) || 1,
    appParams: {
      sizeCot: Number(config.appParams.sizeCot) || 2,
      sizeCa: Number(config.appParams.sizeCa) || 2,
      sizeIoa: Number(config.appParams.sizeIoa) || 3,
      oa: Number(config.appParams.oa) || 0,
    },
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.points)) points.value = s.points
  if (Array.isArray(s.events)) events.value = s.events
  if (Array.isArray(s.files)) files.value = s.files
  if (includeConfig && s.config) {
    const { appParams, ...rest } = s.config
    Object.assign(config, rest)
    if (appParams) Object.assign(config.appParams, appParams)
    if (Array.isArray(s.polls)) polls.value = s.polls.map((x) => ({ ...x }))
  }
}

async function runCmd(method, params = {}, okMsg) {
  try {
    applySnap(await invoke(method, params), false)
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendControl() {
  await runCmd('send_control', {
    ca: Number(cmd.ca) || config.commonAddress,
    typeId: Number(cmd.ctrlType),
    ioa: Number(cmd.ioa) || 0,
    boolVal: Boolean(cmd.boolVal),
    dpi: Number(cmd.dpi) || 0,
    floatVal: Number(cmd.floatVal) || 0,
    intVal: Number(cmd.intVal) || 0,
    selectExec: Boolean(cmd.selectExec),
    deact: Boolean(cmd.deact),
  }, tr('控制命令已发送', 'Control command sent'))
}

async function downloadFile(nof) {
  try {
    const dst = await pickSaveFile(`iec101_nof_${nof}.bin`, '*')
    if (!dst) return
    const res = await invoke('download_file', { ca: Number(cmd.ca) || config.commonAddress, nof, dstPath: dst })
    ElMessage.success(tr(`下载成功: ${res.size} B -> ${dst}`, `Downloaded: ${res.size} B -> ${dst}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `p-${Date.now().toString(36)}`,
    name: tr('周期总召', 'Periodic GI'),
    enabled: true,
    kind: 'gi',
    ca: config.commonAddress || 1,
    ioa: 1,
    qoi: 20,
    intervalMs: 3000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
    okCount: 0,
    errCount: 0,
    latencyMs: 0,
  })
}
async function applyPolls() {
  try {
    await invoke('set_polls', { polls: polls.value.map((x) => ({ ...x, intervalMs: Number(x.intervalMs) || 3000 })) })
    ElMessage.success(tr('轮询配置已下发', 'Poll configuration applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function onLinkModeChange(val) {
  if (val === 'unbalanced' && Number(config.linkAddrLen) === 0) config.linkAddrLen = 1
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('iec101:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('iec101:client_data', (p) => applySnap(p, false)))
  unsubs.push(onEvent('iec101:polls', (list) => {
    if (Array.isArray(list)) polls.value = mergePollResults(polls.value, list)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 8px; flex-wrap: wrap; gap: 8px">
        <span class="muted">{{ tr('模式', 'Mode') }}</span>
        <el-select v-model="config.linkMode" :disabled="running" size="small" style="width: 132px" @change="onLinkModeChange">
          <el-option value="unbalanced" :label="tr('非平衡主从', 'Unbalanced')" />
          <el-option value="balanced" :label="tr('平衡双向', 'Balanced')" />
        </el-select>
        <span class="muted">{{ tr('链路地址长', 'Link Addr Len') }}</span>
        <el-select v-model="config.linkAddrLen" :disabled="running" size="small" style="width: 68px">
          <el-option v-if="config.linkMode === 'balanced'" :value="0" label="0B" />
          <el-option :value="1" label="1B" />
          <el-option :value="2" label="2B" />
        </el-select>
        <span class="muted">{{ tr('从站地址', 'Slave Addr') }}</span><el-input-number v-model="config.linkAddr" :min="0" :max="65534" :controls="false" size="small" style="width: 64px" />
        <span class="muted">COT/CA/IOA</span>
        <el-select v-model="config.appParams.sizeCot" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select>
        <el-select v-model="config.appParams.sizeCa" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select>
        <el-select v-model="config.appParams.sizeIoa" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /><el-option :value="3" label="3" /></el-select>
        <span class="muted">Class2(ms)</span><el-input-number v-model="config.pollIntervalMs" :min="0" :step="500" :controls="false" size="small" style="width: 68px" />
        <el-checkbox v-model="config.autoInitLink" size="small">{{ tr('自动建链', 'Auto Init') }}</el-checkbox>
        <el-checkbox v-model="config.autoGi" size="small">{{ tr('自动总召', 'Auto GI') }}</el-checkbox>
      </div>
      <div class="toolbar-group" style="margin-top: 6px; flex-wrap: wrap; gap: 6px">
        <span class="status-pill" :class="{ running: status.linkReady }"><span class="dot"></span>{{ status.linkReady ? tr('链路就绪', 'Link Ready') : mapStatus(status.state) }}</span>
        <el-tag v-if="status.acdPending" size="small" type="warning">ACD=1</el-tag>
        <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <el-button size="small" :disabled="!running" @click="runCmd('init_link', {}, tr('建链完成', 'Link initialized'))">{{ tr('初始化 (FC=9→0)', 'Init (FC=9→0)') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('reset_link', {}, tr('链路已复位', 'Link reset'))">{{ tr('复位 FC=0', 'Reset FC=0') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('test_link', {}, tr('FC=2 成功', 'FC=2 OK'))">{{ tr('链路测试 FC=2', 'Test FC=2') }}</el-button>
        <el-button v-if="config.linkMode === 'unbalanced'" size="small" :disabled="!running" @click="runCmd('poll_class1')">{{ tr('召唤1级 FC=10', 'Class 1 FC=10') }}</el-button>
        <el-button v-if="config.linkMode === 'unbalanced'" size="small" :disabled="!running" @click="runCmd('poll_class2')">{{ tr('召唤2级 FC=11', 'Class 2 FC=11') }}</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 11px">{{ status.lastError }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('命令与数据', 'Commands & Data')" name="cmd">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
            <span class="muted">CA</span><el-input-number v-model="cmd.ca" :min="1" :max="65534" :controls="false" size="small" style="width: 60px" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('general_interrogation', { ca: cmd.ca, qoi: cmd.qoi })">{{ tr('总召唤 T100', 'GI T100') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('general_interrogation', { qoi: cmd.qoi, broadcast: true })">{{ tr('广播总召 FC=4', 'Broadcast GI FC=4') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('counter_interrogation', { ca: cmd.ca, qcc: cmd.qcc })">{{ tr('计数总召 T101', 'Counter GI T101') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('clock_sync', { ca: cmd.ca })">{{ tr('时钟同步 T103', 'Clock Sync T103') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('test_command', { ca: cmd.ca, tsc: parseInt(cmd.tscHex || '55AA', 16) })">{{ tr('测试 T104', 'Test T104') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('delay_acq', { ca: cmd.ca, delayMs: cmd.delayMs })">{{ tr('延时获得 T106', 'Delay Acq T106') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('reset_process', { ca: cmd.ca, qrp: cmd.qrp })">{{ tr('复位进程 T105', 'Reset T105') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <span class="muted">IOA</span><el-input-number v-model="cmd.ioa" :min="0" :controls="false" size="small" style="width: 72px" />
            <el-button size="small" :disabled="!running" @click="runCmd('read_point', { ca: cmd.ca, ioa: cmd.ioa })">{{ tr('读点 T102', 'Read T102') }}</el-button>
            <el-select v-model="cmd.ctrlType" size="small" style="width: 155px">
              <el-option :value="45" :label="tr('T45 单点遥控', 'T45 Single Cmd')" />
              <el-option :value="46" :label="tr('T46 双点遥控', 'T46 Double Cmd')" />
              <el-option :value="47" :label="tr('T47 升降步', 'T47 Reg Step')" />
              <el-option :value="48" :label="tr('T48 归一化设点', 'T48 Setpoint Norm')" />
              <el-option :value="49" :label="tr('T49 标度化设点', 'T49 Setpoint Scaled')" />
              <el-option :value="50" :label="tr('T50 短浮点设点', 'T50 Setpoint Float')" />
            </el-select>
            <el-switch v-if="cmd.ctrlType === 45" v-model="cmd.boolVal" :active-text="tr('合', 'Close')" :inactive-text="tr('分', 'Open')" size="small" />
            <el-input-number v-else-if="cmd.ctrlType === 46 || cmd.ctrlType === 47" v-model="cmd.dpi" :min="0" :max="3" size="small" style="width: 74px" />
            <el-input-number v-else-if="cmd.ctrlType === 49" v-model="cmd.intVal" size="small" style="width: 90px" />
            <el-input-number v-else v-model="cmd.floatVal" :step="0.1" size="small" style="width: 96px" />
            <el-checkbox v-model="cmd.selectExec" size="small">{{ tr('选择(S/E=1)', 'Select (S/E=1)') }}</el-checkbox>
            <el-button size="small" type="warning" :disabled="!running" @click="sendControl">{{ tr('下发控制', 'Send Control') }}</el-button>
          </div>
        </div>

        <el-table :data="points" border stripe size="small" max-height="245" :empty-text="tr('执行总召唤或等待突发上报后显示点位', 'Run GI or wait for spontaneous reports')">
          <el-table-column prop="ca" label="CA" width="54" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="76" align="right" class-name="mono" />
          <el-table-column prop="typeName" :label="tr('类型', 'Type')" min-width="155" show-overflow-tooltip />
          <el-table-column prop="value" :label="tr('值', 'Value')" min-width="160" class-name="mono" />
          <el-table-column prop="cot" label="COT" width="58" align="center" class-name="mono" />
          <el-table-column prop="timeText" :label="tr('时标', 'Timestamp')" width="165" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('更新', 'Updated')" width="84" class-name="mono" />
        </el-table>
        <div style="display: flex; gap: 8px; margin-top: 8px">
          <el-input v-model="cmd.rawHex" size="small" class="mono" :placeholder="tr('自定义 FT 1.2 原始帧 HEX', 'Custom FT 1.2 raw frame HEX')" />
          <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: cmd.rawHex }, tr('原始帧已发送', 'Raw frame sent'))">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('事件', 'Events')" name="events">
        <div class="section-card" style="margin-bottom: 0; max-height: 290px; overflow: auto">
          <div v-for="(ev, i) in events" :key="i" class="mono" style="font-size: 12px; padding: 3px 0; border-bottom: 1px solid var(--border)">{{ ev }}</div>
          <div v-if="!events.length" class="muted">{{ tr('暂无事件', 'No events') }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('文件服务', 'File Services')" name="files">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('子站文件目录', 'Outstation File Directory') }}</span>
            <el-button size="small" :icon="Refresh" :disabled="!running" @click="runCmd('list_files', { ca: cmd.ca })">{{ tr('查询目录', 'List Dir') }}</el-button>
          </div>
          <el-table :data="files" border stripe size="small" max-height="260" :empty-text="tr('点击查询目录获取子站文件', 'Click List Dir to fetch files')">
            <el-table-column prop="nof" label="NOF" width="80" class-name="mono" />
            <el-table-column prop="fileName" :label="tr('文件名', 'File Name')" min-width="180" class-name="mono" />
            <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="100" align="right" class-name="mono" />
            <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="165" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="145" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" :icon="Download" :disabled="!running" @click="downloadFile(row.nof)">{{ tr('下载', 'Download') }}</el-button>
                <el-button link type="danger" size="small" :disabled="!running" @click="runCmd('delete_file', { ca: cmd.ca, nof: row.nof }, tr('已发送删除', 'Delete sent'))">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Polling')" name="polls">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('周期任务（修改后点击「应用轮询配置」生效；轮询结果仅更新运行统计）', 'Periodic tasks (click Apply Polls to activate; results update stats only)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="applyPolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="260" :empty-text="tr('暂无周期任务', 'No polling tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="138">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option value="gi" :label="tr('总召唤 T100', 'GI T100')" />
                  <el-option value="ci" :label="tr('计数总召 T101', 'Counter GI T101')" />
                  <el-option value="read" :label="tr('读点 T102', 'Read T102')" />
                  <el-option value="clock" :label="tr('对时 T103', 'Clock T103')" />
                  <el-option value="test104" :label="tr('测试 T104', 'Test T104')" />
                  <el-option value="class1" :label="tr('召1级 FC10', 'Class 1 FC10')" />
                  <el-option value="class2" :label="tr('召2级 FC11', 'Class 2 FC11')" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="IOA" width="76"><template #default="{ row }"><el-input-number v-model="row.ioa" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" :label="tr('最近结果', 'Last Result')" min-width="110" />
            <el-table-column :label="tr('成功/失败/ms', 'OK/Err/ms')" width="120" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.latencyMs }}</template>
            </el-table-column>
            <el-table-column prop="lastError" :label="tr('错误', 'Error')" min-width="120" />
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
