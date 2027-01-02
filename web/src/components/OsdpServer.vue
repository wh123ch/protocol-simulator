<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Delete, CreditCard, Key, Lock, Unlock } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('pd')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const opOptions = computed(() => [
  { value: 'POLL', label: tr('POLL 轮询', 'POLL') },
  { value: 'ID', label: tr('ID 标识查询', 'ID') },
  { value: 'CAP', label: tr('CAP 能力查询', 'CAP') },
  { value: 'LSTAT', label: tr('LSTAT 本地状态', 'LSTAT') },
  { value: 'ISTAT', label: tr('ISTAT 输入状态', 'ISTAT') },
  { value: 'OSTAT', label: tr('OSTAT 输出状态', 'OSTAT') },
  { value: 'RSTAT', label: tr('RSTAT 读卡器状态', 'RSTAT') },
  { value: 'OUT', label: tr('OUT 输出控制', 'OUT') },
  { value: 'LED', label: tr('LED 指示灯控制', 'LED') },
  { value: 'BUZ', label: tr('BUZ 蜂鸣器控制', 'BUZ') },
  { value: 'TEXT', label: tr('TEXT 文本显示', 'TEXT') },
  { value: 'COMSET', label: tr('COMSET 通信参数', 'COMSET') },
  { value: 'KEYSET', label: tr('KEYSET 密钥更新', 'KEYSET') },
  { value: 'CHLNG', label: tr('CHLNG 安全挑战', 'CHLNG') },
  { value: 'SCRYPT', label: tr('SCRYPT 安全认证', 'SCRYPT') },
])

const errorCodeOptions = computed(() => [
  { value: '0x01', label: tr('0x01 校验错误 (MSG_CHK)', '0x01 Bad Checksum/CRC') },
  { value: '0x02', label: tr('0x02 长度错误 (CMD_LEN)', '0x02 Command Length') },
  { value: '0x03', label: tr('0x03 未知命令 (CMD_UNKNOWN)', '0x03 Unknown Command') },
  { value: '0x04', label: tr('0x04 序列号错误 (SEQ_NUM)', '0x04 Sequence Number') },
  { value: '0x05', label: tr('0x05 不支持SC/认证失败', '0x05 SC Unsupported/Auth') },
  { value: '0x06', label: tr('0x06 安全条件未满足', '0x06 SC Conditions') },
  { value: '0x09', label: tr('0x09 无法处理记录 (RECORD)', '0x09 Record Error') },
])

const ledColorNames = computed(() => [
  tr('灭', 'Off'),
  tr('红', 'Red'),
  tr('绿', 'Green'),
  tr('琥珀', 'Amber'),
  tr('蓝', 'Blue'),
  tr('品红', 'Magenta'),
  tr('青', 'Cyan'),
  tr('白', 'White'),
])

const readerStatusOptions = computed(() => [
  { value: 0, label: tr('0 正常', '0 Normal') },
  { value: 1, label: tr('1 未连接', '1 Not connected') },
  { value: 2, label: tr('2 防拆报警', '2 Tamper') },
])

const cardFmtOptions = computed(() => [
  { value: 0, label: tr('0 未指定原始位流', '0 Unspecified raw') },
  { value: 1, label: tr('1 Wiegand 原始位流', '1 Raw Wiegand') },
])

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  pdAddress: 0,
  allowBroadcast: true,
  includeMarkByte: true,
  useCrc: true,
  scSupported: true,
  installMode: true,
  requireSc: false,
  scbkHex: '',
  skipSeqCheck: false,
  redactCardData: true,
  numInputs: 4,
  numOutputs: 2,
  numLeds: 2,
  numReaders: 1,
  pdid: {
    vendorCode: 0x001122,
    model: 1,
    version: 2,
    serialNumber: 0x01020304,
    firmwareVer: 0x020200,
  },
  governance: defaultGovernance(),
})

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  faultHits: 0,
  lastSummary: '',
  crcErrCount: 0,
  cksumErrCount: 0,
  addrMismatchCnt: 0,
  seqErrCount: 0,
  nakCount: 0,
  broadcastCount: 0,
  scHandshakes: 0,
  activeAddr: 0,
  activeBaud: 9600,
  scActive: false,
  scUseDefault: false,
  scHasKey: false,
})

const pdState = reactive({
  tamper: false,
  powerFail: false,
  readerTamper: [0],
  inputs: [0, 0, 0, 0],
  outputs: [0, 0],
  leds: [],
  buzzer: { reader: 0, toneCode: 0, onCount: 0, offCount: 0, repCount: 0, updatedAt: '' },
  display: { reader: 0, controlCode: 0, tempTime: 0, row: 1, col: 1, text: '', updatedAt: '' },
  eventQueue: [],
})

const cardForm = reactive({
  readerNo: 0,
  format: 1,
  bitLength: 26,
  dataHex: '01234567',
})

const keypadForm = reactive({
  readerNo: 0,
  keys: '1234#',
})

const extraStats = computed(() => [
  {
    label: tr('安全信道', 'Secure Channel'),
    value: stats.scActive ? (stats.scUseDefault ? 'SCBK-D' : 'SCBK') : tr('未激活', 'Inactive'),
    tone: stats.scActive ? 'ok' : '',
  },
  { label: tr('当前地址 / 波特率', 'Active Addr / Baud'), value: `${stats.activeAddr} / ${stats.activeBaud}` },
  { label: tr('CRC / 校验错', 'CRC / Cksum Err'), value: `${stats.crcErrCount ?? 0} / ${stats.cksumErrCount ?? 0}`, tone: (stats.crcErrCount + stats.cksumErrCount) > 0 ? 'err' : '' },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('序号错 / NAK', 'Seq Err / NAK'), value: `${stats.seqErrCount ?? 0} / ${stats.nakCount ?? 0}`, tone: (stats.seqErrCount + stats.nakCount) > 0 ? 'warn' : '' },
  { label: tr('广播 / SC 握手', 'Bcast / SC Handshakes'), value: `${stats.broadcastCount ?? 0} / ${stats.scHandshakes ?? 0}`, tone: 'ok' },
])

function ledColorLabel(c) {
  return ledColorNames.value[Number(c) || 0] || `Color(${c})`
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    pdAddress: Number(config.pdAddress) || 0,
    numInputs: Number(config.numInputs) || 4,
    numOutputs: Number(config.numOutputs) || 2,
    numLeds: Number(config.numLeds) || 2,
    numReaders: Number(config.numReaders) || 1,
    pdid: {
      vendorCode: Number(config.pdid.vendorCode) || 0,
      model: Number(config.pdid.model) || 0,
      version: Number(config.pdid.version) || 0,
      serialNumber: Number(config.pdid.serialNumber) || 0,
      firmwareVer: Number(config.pdid.firmwareVer) || 0,
    },
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.pdState) {
    pdState.tamper = Boolean(p.pdState.tamper)
    pdState.powerFail = Boolean(p.pdState.powerFail)
    if (Array.isArray(p.pdState.readerTamper)) pdState.readerTamper = [...p.pdState.readerTamper]
    if (Array.isArray(p.pdState.inputs)) pdState.inputs = [...p.pdState.inputs]
    if (Array.isArray(p.pdState.outputs)) pdState.outputs = [...p.pdState.outputs]
    if (Array.isArray(p.pdState.leds)) pdState.leds = p.pdState.leds.map((x) => ({ ...x }))
    if (p.pdState.buzzer) Object.assign(pdState.buzzer, p.pdState.buzzer)
    if (p.pdState.display) Object.assign(pdState.display, p.pdState.display)
    if (Array.isArray(p.pdState.eventQueue)) pdState.eventQueue = p.pdState.eventQueue.map((x) => ({ ...x }))
  }
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, pdid, ...rest } = p.config
    Object.assign(config, rest)
    if (pdid) Object.assign(config.pdid, pdid)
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

async function applyPDState() {
  try {
    applyData(await invoke('set_pd_state', {
      tamper: pdState.tamper,
      powerFail: pdState.powerFail,
      readerTamper: pdState.readerTamper.map((v) => Number(v) || 0),
      inputs: pdState.inputs.map((v) => Number(v) || 0),
      outputs: pdState.outputs.map((v) => Number(v) || 0),
    }), false)
    ElMessage.success(tr('PD 状态已更新', 'PD state updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function queueCard() {
  try {
    applyData(await invoke('queue_card', {
      readerNo: Number(cardForm.readerNo) || 0,
      format: Number(cardForm.format) || 0,
      bitLength: Number(cardForm.bitLength) || 0,
      dataHex: cardForm.dataHex.trim(),
    }), false)
    ElMessage.success(tr('刷卡事件已入队，等待下次 POLL', 'Card swipe queued for next POLL'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function queueKeypad() {
  try {
    applyData(await invoke('queue_keypad', {
      readerNo: Number(keypadForm.readerNo) || 0,
      keys: keypadForm.keys,
    }), false)
    ElMessage.success(tr('按键事件已入队，等待下次 POLL', 'Keypad press queued for next POLL'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearEvents() {
  try {
    applyData(await invoke('clear_events'), false)
    ElMessage.success(tr('事件队列已清空', 'Event queue cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetSC() {
  try {
    applyData(await invoke('reset_sc'), false)
    ElMessage.success(tr('安全信道已复位', 'Secure Channel reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('异常注入规则已生效', 'Fault rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Stats cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 OSDP 配置文件', 'Select OSDP Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('osdp-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('osdp:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('PD 状态与事件', 'PD State & Events')" name="pd">
      <div style="display: flex; flex-direction: column; gap: 10px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('读卡器本地状态与 I/O（PD 地址=' + stats.activeAddr + '）', 'Reader Local State & I/O (PD Addr=' + stats.activeAddr + ')') }}</span>
            <el-button size="small" type="primary" @click="applyPDState">{{ tr('应用状态', 'Apply State') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 14px; margin-bottom: 8px">
            <el-switch v-model="pdState.tamper" :active-text="tr('外壳防拆报警', 'Enclosure Tamper')" :inactive-text="tr('防拆正常', 'Tamper OK')" />
            <el-switch v-model="pdState.powerFail" :active-text="tr('掉电/低压', 'Power Fail')" :inactive-text="tr('供电正常', 'Power OK')" />
            <template v-for="(_, i) in pdState.readerTamper" :key="'rt-' + i">
              <span class="muted">{{ tr(`读卡器#${i}`, `Reader#${i}`) }}</span>
              <el-select v-model="pdState.readerTamper[i]" size="small" style="width: 126px">
                <el-option v-for="o in readerStatusOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </template>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 14px; align-items: center; margin-bottom: 8px">
            <span class="muted">{{ tr('输入触点 (ISTAT):', 'Inputs (ISTAT):') }}</span>
            <el-checkbox v-for="(_, i) in pdState.inputs" :key="'in-' + i" :model-value="Boolean(pdState.inputs[i])" @update:model-value="(v) => pdState.inputs[i] = v ? 1 : 0">IN{{ i }}</el-checkbox>
            <span class="muted" style="margin-left: 12px">{{ tr('输出继电器 (OSTAT):', 'Outputs (OSTAT):') }}</span>
            <el-checkbox v-for="(_, i) in pdState.outputs" :key="'out-' + i" :model-value="Boolean(pdState.outputs[i])" @update:model-value="(v) => pdState.outputs[i] = v ? 1 : 0">OUT{{ i }}</el-checkbox>
          </div>
          <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px">
            <div class="section-card" style="margin-bottom: 0; padding: 8px">
              <div class="muted" style="font-size: 11px; margin-bottom: 4px">{{ tr('LED 状态', 'LED State') }}</div>
              <div v-for="l in pdState.leds" :key="l.ledNumber" class="mono" style="font-size: 12px">
                LED#{{ l.ledNumber }}: T={{ ledColorLabel(l.tempOnColor) }}/{{ ledColorLabel(l.tempOffColor) }} (c={{ l.tempCtrl }}) · P={{ ledColorLabel(l.permOnColor) }}/{{ ledColorLabel(l.permOffColor) }}
              </div>
            </div>
            <div class="section-card" style="margin-bottom: 0; padding: 8px">
              <div class="muted" style="font-size: 11px; margin-bottom: 4px">{{ tr('蜂鸣器 (BUZ)', 'Buzzer (BUZ)') }}</div>
              <div class="mono" style="font-size: 12px">
                tone={{ pdState.buzzer.toneCode }} on={{ pdState.buzzer.onCount }} off={{ pdState.buzzer.offCount }} rep={{ pdState.buzzer.repCount }}
                <span v-if="pdState.buzzer.updatedAt" class="muted"> ({{ pdState.buzzer.updatedAt }})</span>
              </div>
            </div>
            <div class="section-card" style="margin-bottom: 0; padding: 8px">
              <div class="muted" style="font-size: 11px; margin-bottom: 4px">{{ tr('文本屏 (TEXT)', 'Display (TEXT)') }}</div>
              <div class="mono" style="font-size: 12px">
                {{ pdState.display.text || tr('(空)', '(empty)') }}
                <span v-if="pdState.display.updatedAt" class="muted"> [{{ pdState.display.row }},{{ pdState.display.col }} {{ pdState.display.updatedAt }}]</span>
              </div>
            </div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`触发刷卡 / 按键事件队列（待 POLL 取走: ${pdState.eventQueue.length}）`, `Trigger Card / Keypad Queue (Pending POLL: ${pdState.eventQueue.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="clearEvents">{{ tr('清空队列', 'Clear Queue') }}</el-button>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px">
            <span class="muted">{{ tr('读卡器#', 'Reader#') }}</span>
            <el-input-number v-model="cardForm.readerNo" :min="0" :max="7" size="small" style="width: 68px" controls-position="right" />
            <el-select v-model="cardForm.format" size="small" style="width: 158px">
              <el-option v-for="o in cardFmtOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <span class="muted">{{ tr('位数', 'Bits') }}</span>
            <el-input-number v-model="cardForm.bitLength" :min="0" :max="256" size="small" style="width: 78px" controls-position="right" />
            <el-input v-model="cardForm.dataHex" size="small" class="mono" style="width: 170px" :placeholder="tr('卡数据 HEX', 'Card data HEX')" />
            <el-button size="small" type="success" :icon="CreditCard" @click="queueCard">{{ tr('模拟刷卡 (RAW)', 'Swipe Card (RAW)') }}</el-button>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px">
            <span class="muted">{{ tr('读卡器#', 'Reader#') }}</span>
            <el-input-number v-model="keypadForm.readerNo" :min="0" :max="7" size="small" style="width: 68px" controls-position="right" />
            <el-input v-model="keypadForm.keys" size="small" class="mono" style="width: 190px" :placeholder="tr('按键如 1234# (*=7F #=0D)', 'Keys e.g. 1234# (*=7F #=0D)')" />
            <el-button size="small" type="warning" :icon="Key" @click="queueKeypad">{{ tr('模拟按键 (KEYPAD)', 'Press Keys (KEYPAD)') }}</el-button>
          </div>
          <el-table :data="pdState.eventQueue" border stripe size="small" max-height="155" :empty-text="tr('队列为空', 'Queue empty')">
            <el-table-column prop="createdAt" :label="tr('入队时间', 'Time')" width="96" class-name="mono" />
            <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="90" class-name="mono" />
            <el-table-column prop="readerNo" :label="tr('读卡器', 'Reader')" width="72" align="center" />
            <el-table-column :label="tr('内容', 'Payload')" min-width="200" class-name="mono">
              <template #default="{ row }">
                <span v-if="row.kind === 'raw'">fmt={{ row.format }} bits={{ row.bitLength }} {{ config.redactCardData ? tr('[已脱敏]', '[redacted]') : row.dataHex }}</span>
                <span v-else>{{ row.keys }}</span>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('安全信道 (SC)', 'Secure Channel')" name="sc">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('AES-128 安全信道状态与密钥管理', 'AES-128 Secure Channel & Keys') }}</span>
          <el-button size="small" :icon="Unlock" :disabled="!stats.scActive" @click="resetSC">{{ tr('复位 SC 会话', 'Reset SC Session') }}</el-button>
        </div>
        <div style="display: flex; gap: 12px; align-items: center; margin-bottom: 12px; flex-wrap: wrap">
          <span class="status-pill" :class="{ running: stats.scActive }">
            <span class="dot"></span>
            {{ stats.scActive ? tr('安全信道已激活', 'SC Active') : tr('安全信道未建立', 'SC Inactive') }}
          </span>
          <el-tag v-if="stats.scActive" :type="stats.scUseDefault ? 'warning' : 'success'" size="small">
            <el-icon style="vertical-align: middle; margin-right: 3px"><Lock /></el-icon>
            {{ stats.scUseDefault ? 'SCBK-D (Install Key)' : 'Custom SCBK' }}
          </el-tag>
          <span class="muted mono" style="font-size: 12px">{{ tr('累计握手:', 'Handshakes:') }} {{ stats.scHandshakes }}</span>
          <el-tag v-if="stats.scHasKey" size="small" type="info">{{ tr('已配置自定义 SCBK', 'Custom SCBK configured') }}</el-tag>
        </div>
        <el-form label-width="170px" style="max-width: 640px">
          <el-form-item :label="tr('支持安全信道 (SC)', 'Enable Secure Channel')"><el-switch v-model="config.scSupported" /></el-form-item>
          <el-form-item :label="tr('安装模式 (允许 SCBK-D)', 'Install Mode (SCBK-D)')"><el-switch v-model="config.installMode" /></el-form-item>
          <el-form-item :label="tr('强制加密 (拒绝明文命令)', 'Require SC (Reject Plain)')"><el-switch v-model="config.requireSc" /></el-form-item>
          <el-form-item :label="tr('自定义 SCBK (32位HEX)', 'Custom SCBK (32 hex)')">
            <el-input v-model="config.scbkHex" type="password" show-password class="mono" :placeholder="tr('16字节自定义密钥（留空仅使用安装模式 SCBK-D）', '16-byte key (blank = install mode SCBK-D only)')" />
          </el-form-item>
          <el-form-item :label="tr('日志脱敏刷卡明文', 'Redact Card Data in Logs')"><el-switch v-model="config.redactCardData" /></el-form-item>
          <el-form-item>
            <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存安全设置', 'Save Security Settings') }}</el-button>
          </el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="serial"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="serial"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :show-sim="false"
        :target-placeholder="tr('PD 地址或空=全部', 'PD addr or blank=all')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (osdp-server.json)', 'Defaults to protocolSim next to binary (osdp-server.json)') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Restore Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('纯串口与 PD 参数（SIA OSDP v2.2，RS-485 9600 8N1，无 TCP 透传）', 'Serial & PD Parameters (SIA OSDP v2.2, RS-485 9600 8N1, no TCP)') }}</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <el-form inline label-width="148px" style="margin-top: 10px">
          <el-form-item :label="tr('PD 设备地址 (0..126)', 'PD Address (0..126)')"><el-input-number v-model="config.pdAddress" :min="0" :max="126" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('响应广播 0x7F', 'Reply Broadcast 0x7F')"><el-switch v-model="config.allowBroadcast" /></el-form-item>
          <el-form-item :label="tr('附带 0xFF 前导', 'Prepend 0xFF Mark')"><el-switch v-model="config.includeMarkByte" /></el-form-item>
          <el-form-item :label="tr('使用 CRC-16 校验', 'Use CRC-16')"><el-switch v-model="config.useCrc" active-text="CRC16" inactive-text="CKSUM" /></el-form-item>
          <el-form-item :label="tr('跳过序号检查(调试)', 'Skip Seq Check')"><el-switch v-model="config.skipSeqCheck" /></el-form-item>
          <el-form-item :label="tr('输入/输出/LED/读卡器', 'In/Out/LED/Readers')">
            <div style="display: flex; gap: 6px">
              <el-input-number v-model="config.numInputs" :min="1" :max="32" :disabled="running" style="width: 68px" controls-position="right" />
              <el-input-number v-model="config.numOutputs" :min="1" :max="32" :disabled="running" style="width: 68px" controls-position="right" />
              <el-input-number v-model="config.numLeds" :min="1" :max="8" :disabled="running" style="width: 68px" controls-position="right" />
              <el-input-number v-model="config.numReaders" :min="1" :max="8" :disabled="running" style="width: 68px" controls-position="right" />
            </div>
          </el-form-item>
        </el-form>
        <el-divider content-position="left">{{ tr('PDID 设备标识', 'PDID Identification') }}</el-divider>
        <el-form inline label-width="126px">
          <el-form-item :label="tr('厂商 OUI (int)', 'Vendor OUI')"><el-input-number v-model="config.pdid.vendorCode" :min="0" :max="16777215" style="width: 130px" controls-position="right" /></el-form-item>
          <el-form-item :label="tr('型号 (Model)', 'Model')"><el-input-number v-model="config.pdid.model" :min="0" :max="255" style="width: 90px" controls-position="right" /></el-form-item>
          <el-form-item :label="tr('版本 (Version)', 'Version')"><el-input-number v-model="config.pdid.version" :min="0" :max="255" style="width: 90px" controls-position="right" /></el-form-item>
          <el-form-item :label="tr('序列号 (SN)', 'Serial No')"><el-input-number v-model="config.pdid.serialNumber" :min="0" style="width: 140px" controls-position="right" /></el-form-item>
          <el-form-item :label="tr('固件版本 (int)', 'Firmware Ver')"><el-input-number v-model="config.pdid.firmwareVer" :min="0" :max="16777215" style="width: 130px" controls-position="right" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
