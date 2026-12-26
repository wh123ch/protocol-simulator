<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Refresh, Plus, Delete, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickSaveFile, formatError } from '../api'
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
  }, '控制命令已发送')
}

async function downloadFile(nof) {
  try {
    const dst = await pickSaveFile(`iec101_nof_${nof}.bin`, '*')
    if (!dst) return
    const res = await invoke('download_file', { ca: Number(cmd.ca) || config.commonAddress, nof, dstPath: dst })
    ElMessage.success(`下载成功: ${res.size} B -> ${dst}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `p-${Date.now().toString(36)}`,
    name: '周期总召',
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
    ElMessage.success('轮询配置已下发')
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
        <span class="muted">模式</span>
        <el-select v-model="config.linkMode" :disabled="running" size="small" style="width: 118px" @change="onLinkModeChange">
          <el-option value="unbalanced" label="非平衡主从" />
          <el-option value="balanced" label="平衡双向" />
        </el-select>
        <span class="muted">链路地址长</span>
        <el-select v-model="config.linkAddrLen" :disabled="running" size="small" style="width: 68px">
          <el-option v-if="config.linkMode === 'balanced'" :value="0" label="0B" />
          <el-option :value="1" label="1B" />
          <el-option :value="2" label="2B" />
        </el-select>
        <span class="muted">从站地址</span><el-input-number v-model="config.linkAddr" :min="0" :max="65534" :controls="false" size="small" style="width: 64px" />
        <span class="muted">COT/CA/IOA</span>
        <el-select v-model="config.appParams.sizeCot" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select>
        <el-select v-model="config.appParams.sizeCa" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select>
        <el-select v-model="config.appParams.sizeIoa" :disabled="running" size="small" style="width: 54px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /><el-option :value="3" label="3" /></el-select>
        <span class="muted">Class2(ms)</span><el-input-number v-model="config.pollIntervalMs" :min="0" :step="500" :controls="false" size="small" style="width: 68px" />
        <el-checkbox v-model="config.autoInitLink" size="small">自动建链</el-checkbox>
        <el-checkbox v-model="config.autoGi" size="small">自动总召</el-checkbox>
      </div>
      <div class="toolbar-group" style="margin-top: 6px; flex-wrap: wrap; gap: 6px">
        <span class="status-pill" :class="{ running: status.linkReady }"><span class="dot"></span>{{ status.linkReady ? '链路就绪' : status.state }}</span>
        <el-tag v-if="status.acdPending" size="small" type="warning">ACD=1</el-tag>
        <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <el-button size="small" :disabled="!running" @click="runCmd('init_link', {}, '建链完成')">初始化 (FC=9→0)</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('reset_link', {}, '链路已复位')">复位 FC=0</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('test_link', {}, 'FC=2 成功')">链路测试 FC=2</el-button>
        <el-button v-if="config.linkMode === 'unbalanced'" size="small" :disabled="!running" @click="runCmd('poll_class1')">召唤1级 FC=10</el-button>
        <el-button v-if="config.linkMode === 'unbalanced'" size="small" :disabled="!running" @click="runCmd('poll_class2')">召唤2级 FC=11</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 11px">{{ status.lastError }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="命令与数据" name="cmd">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
            <span class="muted">CA</span><el-input-number v-model="cmd.ca" :min="1" :max="65534" :controls="false" size="small" style="width: 60px" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('general_interrogation', { ca: cmd.ca, qoi: cmd.qoi })">总召唤 T100</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('general_interrogation', { qoi: cmd.qoi, broadcast: true })">广播总召 FC=4</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('counter_interrogation', { ca: cmd.ca, qcc: cmd.qcc })">计数总召 T101</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('clock_sync', { ca: cmd.ca })">时钟同步 T103</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('test_command', { ca: cmd.ca, tsc: parseInt(cmd.tscHex || '55AA', 16) })">测试 T104</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('delay_acq', { ca: cmd.ca, delayMs: cmd.delayMs })">延时获得 T106</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('reset_process', { ca: cmd.ca, qrp: cmd.qrp })">复位进程 T105</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <span class="muted">IOA</span><el-input-number v-model="cmd.ioa" :min="0" :controls="false" size="small" style="width: 72px" />
            <el-button size="small" :disabled="!running" @click="runCmd('read_point', { ca: cmd.ca, ioa: cmd.ioa })">读点 T102</el-button>
            <el-select v-model="cmd.ctrlType" size="small" style="width: 125px">
              <el-option :value="45" label="T45 单点遥控" />
              <el-option :value="46" label="T46 双点遥控" />
              <el-option :value="47" label="T47 升降步" />
              <el-option :value="48" label="T48 归一化设点" />
              <el-option :value="49" label="T49 标度化设点" />
              <el-option :value="50" label="T50 短浮点设点" />
            </el-select>
            <el-switch v-if="cmd.ctrlType === 45" v-model="cmd.boolVal" active-text="合" inactive-text="分" size="small" />
            <el-input-number v-else-if="cmd.ctrlType === 46 || cmd.ctrlType === 47" v-model="cmd.dpi" :min="0" :max="3" size="small" style="width: 74px" />
            <el-input-number v-else-if="cmd.ctrlType === 49" v-model="cmd.intVal" size="small" style="width: 90px" />
            <el-input-number v-else v-model="cmd.floatVal" :step="0.1" size="small" style="width: 96px" />
            <el-checkbox v-model="cmd.selectExec" size="small">选择(S/E=1)</el-checkbox>
            <el-button size="small" type="warning" :disabled="!running" @click="sendControl">下发控制</el-button>
          </div>
        </div>

        <el-table :data="points" border stripe size="small" max-height="245" empty-text="执行总召唤或等待突发上报后显示点位">
          <el-table-column prop="ca" label="CA" width="54" align="center" class-name="mono" />
          <el-table-column prop="ioa" label="IOA" width="76" align="right" class-name="mono" />
          <el-table-column prop="typeName" label="类型" min-width="155" show-overflow-tooltip />
          <el-table-column prop="value" label="值" min-width="160" class-name="mono" />
          <el-table-column prop="cot" label="COT" width="58" align="center" class-name="mono" />
          <el-table-column prop="timeText" label="时标" width="165" class-name="mono" />
          <el-table-column prop="updatedAt" label="更新" width="84" class-name="mono" />
        </el-table>
        <div style="display: flex; gap: 8px; margin-top: 8px">
          <el-input v-model="cmd.rawHex" size="small" class="mono" placeholder="自定义 FT 1.2 原始帧 HEX" />
          <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: cmd.rawHex }, '原始帧已发送')">发送原始帧</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane label="事件" name="events">
        <div class="section-card" style="margin-bottom: 0; max-height: 290px; overflow: auto">
          <div v-for="(ev, i) in events" :key="i" class="mono" style="font-size: 12px; padding: 3px 0; border-bottom: 1px solid var(--border)">{{ ev }}</div>
          <div v-if="!events.length" class="muted">暂无事件</div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="文件服务" name="files">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>子站文件目录</span>
            <el-button size="small" :icon="Refresh" :disabled="!running" @click="runCmd('list_files', { ca: cmd.ca })">查询目录</el-button>
          </div>
          <el-table :data="files" border stripe size="small" max-height="260" empty-text="点击查询目录获取子站文件">
            <el-table-column prop="nof" label="NOF" width="80" class-name="mono" />
            <el-table-column prop="fileName" label="文件名" min-width="180" class-name="mono" />
            <el-table-column prop="size" label="大小(B)" width="100" align="right" class-name="mono" />
            <el-table-column prop="modifiedAt" label="修改时间" width="165" class-name="mono" />
            <el-table-column label="操作" width="130" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" :icon="Download" :disabled="!running" @click="downloadFile(row.nof)">下载</el-button>
                <el-button link type="danger" size="small" :disabled="!running" @click="runCmd('delete_file', { ca: cmd.ca, nof: row.nof }, '已发送删除')">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane label="周期轮询" name="polls">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>周期任务（修改后点击「应用轮询配置」生效；轮询结果仅更新运行统计）</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">新增任务</el-button>
              <el-button size="small" type="primary" @click="applyPolls">应用轮询配置</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="260" empty-text="暂无周期任务">
            <el-table-column label="启用" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column label="类型" width="118">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option value="gi" label="总召唤 T100" />
                  <el-option value="ci" label="计数总召 T101" />
                  <el-option value="read" label="读点 T102" />
                  <el-option value="clock" label="对时 T103" />
                  <el-option value="test104" label="测试 T104" />
                  <el-option value="class1" label="召1级 FC10" />
                  <el-option value="class2" label="召2级 FC11" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="IOA" width="76"><template #default="{ row }"><el-input-number v-model="row.ioa" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column label="周期(ms)" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" label="最近结果" min-width="110" />
            <el-table-column label="成功/失败/ms" width="120" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.latencyMs }}</template>
            </el-table-column>
            <el-table-column prop="lastError" label="错误" min-width="120" />
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
