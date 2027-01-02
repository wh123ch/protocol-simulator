<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Lock, Unlock, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('cmd')

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  pdAddress: 0,
  includeMarkByte: true,
  useCrc: true,
  autoSc: false,
  useScbkd: true,
  scbkHex: '',
  redactCardData: true,
  pollIntervalMs: 0,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  portName: '',
  pdAddress: 0,
  scActive: false,
  scUseScbkd: false,
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const pdid = ref(null)
const pdcap = ref([])
const events = ref([])
const polls = ref([])

const outCtrlOptions = computed(() => [
  { value: 0, label: tr('0 NOP 不变', '0 NOP') },
  { value: 1, label: tr('1 永久关', '1 Perm OFF') },
  { value: 2, label: tr('2 永久开', '2 Perm ON') },
  { value: 5, label: tr('5 临时开', '5 Temp ON') },
  { value: 6, label: tr('6 临时关', '6 Temp OFF') },
])

const ledColorOptions = computed(() => [
  { value: 0, label: tr('0 灭', '0 Off') },
  { value: 1, label: tr('1 红', '1 Red') },
  { value: 2, label: tr('2 绿', '2 Green') },
  { value: 3, label: tr('3 琥珀', '3 Amber') },
  { value: 4, label: tr('4 蓝', '4 Blue') },
  { value: 5, label: tr('5 品红', '5 Magenta') },
  { value: 6, label: tr('6 青', '6 Cyan') },
  { value: 7, label: tr('7 白', '7 White') },
])

const textCtrlOptions = computed(() => [
  { value: 1, label: tr('1 永久不换行', '1 Perm NoWrap') },
  { value: 2, label: tr('2 永久换行', '2 Perm Wrap') },
  { value: 3, label: tr('3 临时不换行', '3 Temp NoWrap') },
  { value: 4, label: tr('4 临时换行', '4 Temp Wrap') },
])

const pollKindOptions = computed(() => [
  { value: 'poll', label: tr('POLL 轮询', 'POLL') },
  { value: 'lstat', label: tr('LSTAT 本地状态', 'LSTAT') },
  { value: 'istat', label: tr('ISTAT 输入状态', 'ISTAT') },
  { value: 'ostat', label: tr('OSTAT 输出状态', 'OSTAT') },
  { value: 'rstat', label: tr('RSTAT 读卡器状态', 'RSTAT') },
  { value: 'id', label: tr('ID 标识查询', 'ID') },
  { value: 'cap', label: tr('CAP 能力查询', 'CAP') },
])

const cmd = reactive({
  outNo: 0,
  outCtrl: 2,
  outTimer: 50,
  ledReader: 0,
  ledNo: 0,
  tempCtrl: 2,
  tempOnColor: 2,
  tempOffColor: 0,
  tempTimer: 20,
  permCtrl: 1,
  permOnColor: 3,
  permOffColor: 0,
  buzTone: 2,
  buzOn: 2,
  buzOff: 2,
  buzRep: 2,
  textCtrl: 1,
  textTempTime: 5,
  textRow: 1,
  textCol: 1,
  textVal: 'ACCESS GRANTED',
  comAddr: 1,
  comBaud: 19200,
  newKeyHex: '',
  rawHex: 'FF 53 00 08 00 04 60 6E 6D',
})

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    pdAddress: Number(config.pdAddress) || 0,
    pollIntervalMs: Number(config.pollIntervalMs) || 0,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.pdid !== undefined) pdid.value = s.pdid
  if (Array.isArray(s.pdcap)) pdcap.value = s.pdcap
  if (Array.isArray(s.events)) events.value = s.events
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    if (Array.isArray(s.polls)) polls.value = s.polls.map((x) => ({ ...x }))
  }
}

async function runCmd(method, params = {}, okMsg) {
  try {
    applySnap(await invoke(method, params), false)
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function startSC() {
  await runCmd('sc_handshake', { useScbkd: config.useScbkd, scbkHex: config.scbkHex.trim() }, tr('安全信道握手成功', 'Secure Channel established'))
}

async function sendLED() {
  await runCmd('cmd_led', {
    reader: Number(cmd.ledReader) || 0,
    ledNumber: Number(cmd.ledNo) || 0,
    tempCtrl: Number(cmd.tempCtrl) || 0,
    tempOnCount: 5,
    tempOffCount: 5,
    tempOnColor: Number(cmd.tempOnColor) || 0,
    tempOffColor: Number(cmd.tempOffColor) || 0,
    tempTimer: Number(cmd.tempTimer) || 0,
    permCtrl: Number(cmd.permCtrl) || 0,
    permOnCount: 5,
    permOffCount: 5,
    permOnColor: Number(cmd.permOnColor) || 0,
    permOffColor: Number(cmd.permOffColor) || 0,
  }, tr('LED 命令已确认', 'LED command ACKed'))
}

async function sendKeyset() {
  await runCmd('cmd_keyset', { keyHex: cmd.newKeyHex.trim() }, tr('KEYSET 已确认并切换密钥', 'KEYSET ACKed and key updated'))
}

function addPoll() {
  polls.value.push({
    id: `p-${Date.now().toString(36)}`,
    name: tr('周期轮询', 'Periodic Poll'),
    enabled: true,
    kind: 'poll',
    intervalMs: 1000,
    lastValue: '',
    lastError: '',
    updatedAt: '',
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
  })
}

async function applyPolls() {
  try {
    await invoke('set_polls', { polls: polls.value.map((x) => ({ ...x, intervalMs: Number(x.intervalMs) || 1000 })) })
    ElMessage.success(tr('轮询配置已下发', 'Poll configuration applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function formatFW(v) {
  const n = Number(v) || 0
  return `${(n >> 16) & 0xFF}.${(n >> 8) & 0xFF}.${n & 0xFF}`
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('osdp:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('osdp:client_data', (p) => applySnap(p, false)))
  unsubs.push(onEvent('osdp:polls', (list) => {
    if (Array.isArray(list)) mergePollResults(polls.value, list)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 8px; flex-wrap: wrap; gap: 10px">
        <span class="muted">{{ tr('目标 PD 地址', 'PD Addr') }}</span>
        <el-input-number v-model="config.pdAddress" :min="0" :max="126" :disabled="running" :controls="false" size="small" style="width: 64px" />
        <el-checkbox v-model="config.includeMarkByte" :disabled="running" size="small">{{ tr('0xFF 前导', '0xFF Mark') }}</el-checkbox>
        <el-checkbox v-model="config.useCrc" :disabled="running" size="small">CRC-16</el-checkbox>
        <el-checkbox v-model="config.redactCardData" size="small">{{ tr('卡数据脱敏', 'Redact Card') }}</el-checkbox>
        <el-checkbox v-model="config.autoSc" :disabled="running" size="small">{{ tr('连接后自动 SC', 'Auto SC') }}</el-checkbox>
        <el-checkbox v-model="config.useScbkd" size="small">SCBK-D</el-checkbox>
        <el-input v-if="!config.useScbkd" v-model="config.scbkHex" type="password" show-password size="small" class="mono" style="width: 240px" :placeholder="tr('32位HEX自定义 SCBK', '32-hex custom SCBK')" />
      </div>
      <div class="toolbar-group" style="margin-top: 6px; flex-wrap: wrap; gap: 8px">
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? tr('串口已打开', 'Serial Open') : mapStatus(status.state) }}</span>
        <span class="status-pill" :class="{ running: status.scActive }"><span class="dot"></span>{{ status.scActive ? (status.scUseScbkd ? 'SC: SCBK-D' : 'SC: SCBK') : tr('SC 未激活', 'SC Inactive') }}</span>
        <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <el-button size="small" type="success" :icon="Lock" :disabled="!running" @click="startSC">{{ tr('建立安全信道', 'SC Handshake') }}</el-button>
        <el-button size="small" :icon="Unlock" :disabled="!running || !status.scActive" @click="runCmd('sc_reset', {}, tr('SC 已复位', 'SC reset'))">{{ tr('复位 SC', 'Reset SC') }}</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 11px">{{ status.lastError }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('命令控制', 'Commands')" name="cmd">
        <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 8px">
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('poll')">POLL</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_id')">ID</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_id', { broadcast: true })">{{ tr('ID (广播 0x7F)', 'ID (Bcast 0x7F)') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_cap')">CAP</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_cap', { broadcast: true })">{{ tr('CAP (广播 0x7F)', 'CAP (Bcast 0x7F)') }}</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_lstat')">LSTAT</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_istat')">ISTAT</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_ostat')">OSTAT</el-button>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_rstat')">RSTAT</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 8px">
            <span class="muted">OUT#</span><el-input-number v-model="cmd.outNo" :min="0" :max="31" size="small" style="width: 62px" controls-position="right" />
            <el-select v-model="cmd.outCtrl" size="small" style="width: 118px"><el-option v-for="o in outCtrlOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
            <span class="muted">t×100ms</span><el-input-number v-model="cmd.outTimer" :min="0" :max="65535" size="small" style="width: 72px" controls-position="right" />
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_out', { outputNo: cmd.outNo, controlCode: cmd.outCtrl, timerCount: cmd.outTimer }, tr('OUT 已确认', 'OUT ACKed'))">OUT</el-button>

            <span class="muted" style="margin-left: 10px">BUZ tone</span><el-input-number v-model="cmd.buzTone" :min="0" :max="2" size="small" style="width: 58px" controls-position="right" />
            <span class="muted">on/off/rep</span>
            <el-input-number v-model="cmd.buzOn" :min="0" :max="255" size="small" style="width: 54px" controls-position="right" />
            <el-input-number v-model="cmd.buzOff" :min="0" :max="255" size="small" style="width: 54px" controls-position="right" />
            <el-input-number v-model="cmd.buzRep" :min="0" :max="255" size="small" style="width: 54px" controls-position="right" />
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_buz', { reader: 0, toneCode: cmd.buzTone, onCount: cmd.buzOn, offCount: cmd.buzOff, repCount: cmd.buzRep }, tr('BUZ 已确认', 'BUZ ACKed'))">BUZ</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 8px">
            <span class="muted">LED#</span><el-input-number v-model="cmd.ledNo" :min="0" :max="7" size="small" style="width: 58px" controls-position="right" />
            <span class="muted">{{ tr('临时色', 'Temp') }}</span><el-select v-model="cmd.tempOnColor" size="small" style="width: 92px"><el-option v-for="o in ledColorOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
            <span class="muted">{{ tr('永久色', 'Perm') }}</span><el-select v-model="cmd.permOnColor" size="small" style="width: 92px"><el-option v-for="o in ledColorOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
            <el-button size="small" :disabled="!running" @click="sendLED">LED</el-button>

            <el-select v-model="cmd.textCtrl" size="small" style="width: 132px; margin-left: 10px"><el-option v-for="o in textCtrlOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select>
            <el-input v-model="cmd.textVal" size="small" class="mono" style="width: 180px" />
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_text', { reader: 0, controlCode: cmd.textCtrl, tempTime: cmd.textTempTime, row: cmd.textRow, col: cmd.textCol, text: cmd.textVal }, tr('TEXT 已确认', 'TEXT ACKed'))">TEXT</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
            <span class="muted">COMSET addr</span><el-input-number v-model="cmd.comAddr" :min="0" :max="126" size="small" style="width: 64px" controls-position="right" />
            <el-select v-model="cmd.comBaud" size="small" style="width: 94px"><el-option v-for="b in [9600,19200,38400,57600,115200]" :key="b" :value="b" :label="String(b)" /></el-select>
            <el-button size="small" :disabled="!running" @click="runCmd('cmd_comset', { address: cmd.comAddr, baudRate: cmd.comBaud }, tr('COMSET 已确认', 'COMSET ACKed'))">COMSET</el-button>

            <el-input v-model="cmd.newKeyHex" type="password" show-password size="small" class="mono" style="width: 230px; margin-left: 10px" :placeholder="tr('新 SCBK (32位HEX, 需先建SC)', 'New SCBK (32-hex, SC required)')" />
            <el-button size="small" type="warning" :disabled="!running || !status.scActive" @click="sendKeyset">KEYSET</el-button>
          </div>
        </div>

        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 8px; margin-bottom: 8px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px">
            <div class="muted" style="font-size: 11px; margin-bottom: 4px">{{ tr('最近 PDID 标识', 'Last PDID') }}</div>
            <div v-if="pdid" class="mono" style="font-size: 12px">
              OUI=0x{{ (pdid.vendorCode || 0).toString(16).toUpperCase().padStart(6, '0') }} Model={{ pdid.model }} Ver={{ pdid.version }} SN=0x{{ (pdid.serialNumber || 0).toString(16).toUpperCase().padStart(8, '0') }} FW={{ formatFW(pdid.firmwareVer) }}
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('尚未查询', 'Not queried') }}</div>
          </div>
          <div class="section-card" style="margin-bottom: 0; padding: 8px">
            <div class="muted" style="font-size: 11px; margin-bottom: 4px">{{ tr(`最近 PDCAP 能力 (${pdcap.length})`, `Last PDCAP (${pdcap.length})`) }}</div>
            <div v-if="pdcap.length" class="mono" style="font-size: 11px; display: flex; flex-wrap: wrap; gap: 6px">
              <span v-for="c in pdcap" :key="c.functionCode">C{{ c.functionCode }}({{ c.complianceLevel }}/{{ c.numItems }})</span>
            </div>
            <div v-else class="muted" style="font-size: 12px">{{ tr('尚未查询', 'Not queried') }}</div>
          </div>
        </div>

        <div style="display: flex; gap: 8px">
          <el-input v-model="cmd.rawHex" size="small" class="mono" :placeholder="tr('自定义 OSDP 原始帧 HEX', 'Custom OSDP raw frame HEX')" />
          <el-button size="small" :disabled="!running" @click="runCmd('send_raw', { hex: cmd.rawHex }, tr('原始帧已发送', 'Raw frame sent'))">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`事件流 (${events.length})`, `Events (${events.length})`)" name="events">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('刷卡 RAW / 按键 KEYPAD / 状态报告 / 安全信道事件', 'Card RAW / Keypad / Status / SC Events') }}</span>
            <el-button size="small" :icon="Delete" @click="runCmd('clear_events')">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <el-table :data="events" border stripe size="small" max-height="260" :empty-text="tr('暂无事件', 'No events')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="104" class-name="mono" />
            <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="90" class-name="mono" />
            <el-table-column prop="summary" :label="tr('摘要', 'Summary')" min-width="220" />
            <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="180" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Polling')" name="polls">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('周期 POLL/状态任务（修改后点击「应用轮询配置」生效；后端推送仅回填运行结果）', 'Periodic POLL/status tasks (click Apply Polls; backend updates results only)') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增任务', 'Add Task') }}</el-button>
              <el-button size="small" type="primary" @click="applyPolls">{{ tr('应用轮询配置', 'Apply Polls') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border size="small" max-height="260" :empty-text="tr('暂无周期任务', 'No polling tasks')">
            <el-table-column :label="tr('启用', 'On')" width="54" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" size="small" /></template></el-table-column>
            <el-table-column :label="tr('命令', 'Cmd')" width="150">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small" style="width: 100%">
                  <el-option v-for="o in pollKindOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
            <el-table-column prop="lastValue" :label="tr('最近结果', 'Last Result')" min-width="110" />
            <el-table-column :label="tr('成功/失败/ms', 'OK/Err/ms')" width="120" class-name="mono">
              <template #default="{ row }">{{ row.okCount }}/{{ row.errCount }}/{{ row.lastLatencyMs }}</template>
            </el-table-column>
            <el-table-column prop="lastError" :label="tr('错误', 'Error')" min-width="120" />
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
