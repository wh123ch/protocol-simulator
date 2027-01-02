<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Refresh, Plus, Delete, Search } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('data')

const config = reactive({
  transport: 'tcp',
  host: '127.0.0.1',
  port: 10001,
  portName: '',
  baudRate: 2400,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  primaryAddr: 1,
  requestTimeoutMs: 1500,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  transport: 'tcp',
  selectedMask: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const lastMeter = ref(null)
const discovered = ref([])
const polls = ref([])
const lastCmdResult = ref(null)

const cmd = reactive({
  addr: 1,
  secondaryMask: '1234FFFF2D2CFFFF',
  newPrimary: 5,
  resetSubcode: 0,
  scanStart: 1,
  scanEnd: 10,
  rawHex: '10 40 01 41 16',
})

const stateLabel = computed(() => {
  if (status.state === 'connected') {
    return config.transport === 'serial' ? tr('串口已打开', 'Serial Open') : tr('已连接', 'Connected')
  }
  return mapStatus(status.state)
})

const pollKindOptions = computed(() => [
  { value: 'req_ud2', label: tr('REQ_UD2 抄表数据', 'REQ_UD2 Readout') },
  { value: 'req_ud1', label: tr('REQ_UD1 告警状态', 'REQ_UD1 Alarm') },
  { value: 'snd_nke', label: tr('SND_NKE 链路初始化', 'SND_NKE Init') },
  { value: 'select_and_read', label: tr('二级选择并抄表', 'Select & Read') },
])

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 10001,
    baudRate: Number(config.baudRate) || 2400,
    dataBits: Number(config.dataBits) || 8,
    primaryAddr: Number(config.primaryAddr) || 1,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 1500,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.lastMeter !== undefined) lastMeter.value = s.lastMeter
  if (Array.isArray(s.discovered)) discovered.value = s.discovered
  if (s.lastCmdResult !== undefined) lastCmdResult.value = s.lastCmdResult
  if (includeConfig) {
    if (s.config) {
      Object.assign(config, s.config)
      cmd.addr = Number(s.config.primaryAddr) || 1
    }
    if (Array.isArray(s.polls)) polls.value = s.polls.map((x) => ({ ...x }))
  }
}

async function runCmd(method, params = {}, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(okMsg)
    else if (res?.lastCmdResult?.summary) ElMessage.success(res.lastCmdResult.summary)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `p-${Date.now().toString(36)}`,
    name: tr('周期抄表', 'Periodic Readout'),
    enabled: true,
    kind: 'req_ud2',
    addr: Number(cmd.addr) || 1,
    mask: cmd.secondaryMask,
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
    await invoke('set_polls', {
      polls: polls.value.map((x) => ({
        ...x,
        addr: Number(x.addr) || 0,
        intervalMs: Number(x.intervalMs) || 3000,
      })),
    })
    ElMessage.success(tr('周期轮询配置已生效', 'Polling tasks applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function pickMeter(row) {
  cmd.addr = row.primaryAddr
  if (row.secondaryHex) cmd.secondaryMask = row.secondaryHex
  lastMeter.value = row
  tab.value = 'data'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('mbus:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('mbus:client_data', (p) => applySnap(p, false)))
  unsubs.push(onEvent('mbus:polls', (list) => {
    if (Array.isArray(list)) mergePollResults(polls.value, list)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('网关地址', 'Gateway') }}</span>
        <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" size="small" class="mono" style="width: 132px" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 118px">
          <el-option value="tcp" label="TCP" />
          <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
        </el-select>
        <template v-if="config.transport === 'tcp'">
          <span class="muted">{{ tr('端口', 'Port') }}</span>
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" size="small" style="width: 70px" />
          <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('间隔(ms)', 'Retry(ms)') }}</span>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" :controls="false" size="small" style="width: 66px" />
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
      </div>
      <SerialConfigBar v-if="config.transport === 'serial'" :model-value="config" :disabled="running" show-timeout style="margin-bottom: 6px" />

      <div style="display: flex; align-items: center; gap: 8px; min-height: 24px; margin-bottom: 6px; overflow: hidden">
        <span class="status-pill" style="flex-shrink: 0" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 11px; flex-shrink: 0">
          TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}
        </span>
        <el-tag v-if="status.selectedMask" size="small" type="success" class="mono">SEL={{ status.selectedMask }}</el-tag>
        <div
          class="mono"
          :title="[status.lastError, lastCmdResult?.summary].filter(Boolean).join(' | ')"
          style="flex: 1; min-width: 0; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; text-align: right"
        >
          <span v-if="status.lastError" style="color: var(--el-color-danger); margin-right: 10px">{{ status.lastError }}</span>
          <span v-if="lastCmdResult?.summary" class="muted">{{ lastCmdResult.summary }}</span>
        </div>
      </div>

      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('目标地址 A', 'Target Addr') }}</span>
        <el-input-number v-model="cmd.addr" :min="0" :max="255" :controls="false" size="small" style="width: 58px" />
        <el-button size="small" :disabled="!running" @click="runCmd('snd_nke', { addr: cmd.addr })">SND_NKE</el-button>
        <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('req_ud2', { addr: cmd.addr })">{{ tr('抄表 REQ_UD2', 'Read REQ_UD2') }}</el-button>
        <el-button size="small" :disabled="!running" @click="runCmd('req_ud1', { addr: cmd.addr })">{{ tr('告警 REQ_UD1', 'Alarm REQ_UD1') }}</el-button>
        <el-button size="small" :disabled="!running" @click="cmd.addr = 253; runCmd('req_ud2', { addr: 253 })">{{ tr('读已选二级(253)', 'Read Sel(253)') }}</el-button>
      </div>

      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
        <span class="muted">{{ tr('二级掩码(16H)', 'Secondary Mask') }}</span>
        <el-input v-model="cmd.secondaryMask" size="small" class="mono" style="width: 170px" placeholder="1234FFFF2D2CFFFF" />
        <el-button size="small" type="success" :disabled="!running" @click="runCmd('select_secondary', { mask: cmd.secondaryMask })">{{ tr('选择二级 (CI=0x52)', 'Select Secondary') }}</el-button>
        <span class="muted" style="margin-left: 6px">{{ tr('范围扫描', 'Scan') }}</span>
        <el-input-number v-model="cmd.scanStart" :min="0" :max="250" :controls="false" size="small" style="width: 48px" />
        <span class="muted">~</span>
        <el-input-number v-model="cmd.scanEnd" :min="0" :max="250" :controls="false" size="small" style="width: 48px" />
        <el-button size="small" :icon="Search" :disabled="!running" @click="runCmd('scan_primary', { start: cmd.scanStart, end: cmd.scanEnd })">{{ tr('扫描主地址', 'Scan Primary') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('解析记录 (DIF/VIF)', 'Decoded Records')" name="data">
        <div v-if="lastMeter" class="section-card" style="padding: 6px 12px; margin-bottom: 8px; display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px" >
          <span><strong>{{ tr('主地址:', 'Addr:') }}</strong> <span class="mono">{{ lastMeter.primaryAddr }}</span></span>
          <span><strong>{{ tr('表号:', 'ID:') }}</strong> <span class="mono">{{ lastMeter.id }}</span></span>
          <span><strong>{{ tr('厂商:', 'Mfg:') }}</strong> <span class="mono">{{ lastMeter.manufacturer }}</span></span>
          <span><strong>{{ tr('介质:', 'Medium:') }}</strong> {{ lastMeter.mediumName }}</span>
          <span><strong>{{ tr('访问号:', 'Acc#:') }}</strong> <span class="mono">{{ lastMeter.accessNo }}</span></span>
          <span><strong>{{ tr('状态:', 'Status:') }}</strong> <span class="mono">0x{{ Number(lastMeter.status || 0).toString(16).toUpperCase().padStart(2, '0') }}</span></span>
          <span><strong>{{ tr('二级:', 'Sec:') }}</strong> <span class="mono">{{ lastMeter.secondaryHex }}</span></span>
        </div>

        <el-table :data="lastMeter?.records || []" border stripe size="small" max-height="265" :empty-text="tr('点击「抄表 REQ_UD2」查看解码后的 DIF/VIF 数据记录', 'Click Read REQ_UD2 to inspect decoded DIF/VIF records')">
          <el-table-column prop="index" label="#" width="42" align="center" class-name="mono" />
          <el-table-column prop="difHex" label="DIF" width="60" align="center" class-name="mono" />
          <el-table-column prop="vifHex" label="VIF" width="60" align="center" class-name="mono" />
          <el-table-column prop="function" :label="tr('功能域', 'Func')" width="90" />
          <el-table-column label="S/T" width="58" align="center" class-name="mono">
            <template #default="{ row }">{{ row.storage }}/{{ row.tariff }}</template>
          </el-table-column>
          <el-table-column prop="quantity" :label="tr('物理量', 'Quantity')" min-width="110" />
          <el-table-column :label="tr('解码值', 'Value')" min-width="130" class-name="mono">
            <template #default="{ row }">
              <span style="white-space: normal; word-break: break-all">{{ row.value }} <span v-if="row.unit && row.unit !== 'date' && row.unit !== 'datetime'" class="muted">{{ row.unit }}</span></span>
            </template>
          </el-table-column>
          <el-table-column prop="dataType" :label="tr('编码类型', 'Type')" width="110" class-name="mono" />
          <el-table-column prop="rawHex" label="RAW" min-width="105" class-name="mono" />
        </el-table>

        <div class="section-card" style="padding: 8px 12px; margin-top: 8px; margin-bottom: 0">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px; margin-bottom: 6px">
            <span class="muted">{{ tr('新主地址(CI=0x51)', 'New Primary') }}</span>
            <el-input-number v-model="cmd.newPrimary" :min="0" :max="250" :controls="false" size="small" style="width: 58px" />
            <el-button size="small" type="warning" :disabled="!running" @click="runCmd('set_primary', { oldAddr: cmd.addr, newAddr: cmd.newPrimary })">{{ tr('修改主地址', 'Set Primary') }}</el-button>
            <span class="muted" style="margin-left: 8px">{{ tr('复位子码(CI=0x50)', 'Reset Sub') }}</span>
            <el-input-number v-model="cmd.resetSubcode" :min="0" :max="255" :controls="false" size="small" style="width: 58px" />
            <el-button size="small" :disabled="!running" @click="runCmd('app_reset', { addr: cmd.addr, subcode: cmd.resetSubcode })">{{ tr('应用复位', 'App Reset') }}</el-button>
          </div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="cmd.rawHex" size="small" class="mono" :placeholder="tr('自定义 M-Bus FT 1.2 原始帧 HEX', 'Custom M-Bus FT 1.2 raw frame HEX')" />
            <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: cmd.rawHex })">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`已发现表计 (${discovered.length})`, `Discovered (${discovered.length})`)" name="meters">
        <el-table :data="discovered" border stripe size="small" max-height="320" :empty-text="tr('执行扫描或抄表后自动收录', 'Meters appear here after scan or readout')">
          <el-table-column prop="primaryAddr" :label="tr('主地址', 'Addr')" width="70" align="center" class-name="mono" />
          <el-table-column prop="id" :label="tr('表号', 'ID')" width="104" class-name="mono" />
          <el-table-column prop="manufacturer" :label="tr('厂商', 'Mfg')" width="62" align="center" class-name="mono" />
          <el-table-column prop="mediumName" :label="tr('介质', 'Medium')" width="130" />
          <el-table-column prop="secondaryHex" :label="tr('二级地址', 'Secondary')" min-width="160" class-name="mono" />
          <el-table-column prop="accessNo" :label="tr('访问号', 'Acc#')" width="68" align="center" class-name="mono" />
          <el-table-column :label="tr('记录数', 'Recs')" width="68" align="center">
            <template #default="{ row }">{{ row.records?.length || 0 }}</template>
          </el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="104" class-name="mono" />
          <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="pickMeter(row)">{{ tr('查看', 'Inspect') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="polls">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('周期抄表任务', 'Periodic Polling Tasks') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="applyPolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="290" :empty-text="tr('暂无周期任务', 'No polling tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column :label="tr('操作', 'Kind')" width="156">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option v-for="o in pollKindOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('地址/掩码', 'Addr / Mask')" min-width="155">
              <template #default="{ row }">
                <el-input v-if="row.kind === 'select_and_read'" v-model="row.mask" size="small" class="mono" placeholder="1234FFFF2D2CFFFF" />
                <el-input-number v-else v-model="row.addr" :min="0" :max="255" :controls="false" size="small" style="width: 90px" />
              </template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="102"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="500" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" :label="tr('最近结果', 'Last Result')" min-width="140">
              <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.lastValue || row.lastError }}</span></template>
            </el-table-column>
            <el-table-column :label="tr('成功/失败/ms', 'OK/Err/ms')" width="110" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.latencyMs }}</template>
            </el-table-column>
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
