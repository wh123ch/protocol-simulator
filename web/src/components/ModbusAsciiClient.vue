<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion, Download, Upload } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'
import {
  RTU_FC_OPTIONS,
  DIAG_SUB_OPTIONS,
  BYTE_ORDERS,
  toInt16,
  toHex16,
  toBin16,
  parseRegInput,
  decodePair,
  encodeValueToRegs,
  deviceObjName,
} from '../utils/modbus'

const rtuFcOptions = computed(() => {
  const enMap = {
    0x01: '0x01 Read Coils',
    0x02: '0x02 Read Discrete Inputs',
    0x03: '0x03 Read Holding Regs',
    0x04: '0x04 Read Input Regs',
    0x05: '0x05 Write Single Coil',
    0x06: '0x06 Write Single Reg',
    0x07: '0x07 Read Exception Status (serial)',
    0x08: '0x08 Diagnostics (serial)',
    0x0b: '0x0B Get Comm Event Counter (serial)',
    0x0f: '0x0F Write Multiple Coils',
    0x10: '0x10 Write Multiple Regs',
    0x11: '0x11 Report Server ID (serial)',
    0x16: '0x16 Mask Write Reg',
    0x17: '0x17 Read/Write Multi Regs',
    0x18: '0x18 Read FIFO Queue',
    0x2b: '0x2B/0x0E Read Device ID',
  }
  return RTU_FC_OPTIONS.map((fc) => ({ ...fc, label: tr(fc.label, enMap[fc.code] || fc.label) }))
})

const diagSubOptions = computed(() => {
  const enMap = {
    0x0000: '0x0000 Return Query Data',
    0x000a: '0x000A Clear Counters',
    0x000b: '0x000B Bus Message Count',
    0x000c: '0x000C Comm Error Count',
    0x000d: '0x000D Exception Count',
    0x000e: '0x000E Server Message Count',
    0x000f: '0x000F No Response Count',
  }
  return DIAG_SUB_OPTIONS.map((d) => ({ ...d, label: tr(d.label, enMap[d.value] || d.label) }))
})

const byteOrders = computed(() => {
  const enMap = {
    ABCD: 'ABCD (Big-Endian)',
    CDAB: 'CDAB (Word Swap)',
    BADC: 'BADC (Byte Swap)',
    DCBA: 'DCBA (Little-Endian)',
  }
  return BYTE_ORDERS.map((o) => ({ ...o, label: tr(o.label, enMap[o.value] || o.label) }))
})

const quickRefRows = computed(() => [
  { fc: '0x01 / 0x02', name: tr('读线圈 / 离散输入', 'Read Coils / Discrete Inputs'), limit: 'Qty ∈ [1, 2000 (0x07D0)]', note: tr('LSB 为起始地址，末字节高位补 0', 'LSB is start address; pad trailing high bits with 0') },
  { fc: '0x03 / 0x04', name: tr('读保持 / 输入寄存器', 'Read Holding / Input Regs'), limit: 'Qty ∈ [1, 125 (0x007D)]', note: tr('每寄存器 2 字节，高字节在前', '2 bytes per register, high byte first') },
  { fc: '0x05 / 0x06', name: tr('写单线圈 / 单寄存器', 'Write Single Coil / Reg'), limit: tr('支持广播 0', 'Broadcast 0 allowed'), note: tr('单播正常应答原样回显，广播不应答', 'Unicast echoes verbatim; broadcast has no reply') },
  { fc: '0x07', name: tr('读异常状态 (串口)', 'Read Exception Status (serial)'), limit: tr('无请求参数', 'No request params'), note: tr('返回 1B 内部异常状态字节', 'Returns 1B internal exception status byte') },
  { fc: '0x08', name: tr('串口诊断 (串口)', 'Serial Diagnostics (serial)'), limit: 'SubFunc=0x0000/0A~0F', note: tr('回环查询、清除与读取诊断计数器', 'Loopback query, clear, and read diagnostic counters') },
  { fc: '0x0B', name: tr('获取通信事件计数', 'Get Comm Event Counter'), limit: tr('无请求参数', 'No request params'), note: tr('返回 2B Status + 2B EventCount', 'Returns 2B Status + 2B EventCount') },
  { fc: '0x0F / 0x10', name: tr('写多线圈 / 多寄存器', 'Write Multi Coils / Regs'), limit: tr('支持广播 0', 'Broadcast 0 allowed'), note: tr('位 ≤1968，寄存器 ≤123', 'Bits ≤1968, registers ≤123') },
  { fc: '0x11', name: tr('报告从站 ID (串口)', 'Report Server ID (serial)'), limit: tr('无请求参数', 'No request params'), note: tr('返回 ServerID + RunIndicator(0xFF) + 描述', 'Returns ServerID + RunIndicator(0xFF) + info') },
  { fc: '0x16 / 0x17', name: tr('掩码写 / 读写多寄存器', 'Mask Write / RW Multi Regs'), limit: tr('0x17 读≤125 写≤121', '0x17 R≤125 W≤121'), note: tr('0x16 支持广播 0；0x17 先写后读', '0x16 allows broadcast 0; 0x17 writes then reads') },
  { fc: '0x18', name: tr('读 FIFO 队列', 'Read FIFO Queue'), limit: 'FIFOCount ≤ 31', note: tr('读取不清空；超 31 返回异常 0x03', 'Non-destructive; >31 returns exc 0x03') },
  { fc: '0x2B / 0x0E', name: tr('读设备标识', 'Read Device ID'), limit: 'Code ∈ {01..04}', note: tr('超长时 MoreFollows=0xFF 分段', 'MoreFollows=0xFF chunks when oversized') },
])

defineProps({
  running: Boolean,
})

const hexByte = (v) => ((Number(v) || 0) & 0xff).toString(16).toUpperCase().padStart(2, '0')

const tab = ref('manual')
const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 7,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  transport: 'serial',
  defaultSlaveAddr: 1,
  retries: 1,
  interCharTimeoutMs: 1000,
  strictUppercaseRx: false,
})

const status = reactive({
  state: 'stopped',
  portName: '',
  lineSpec: '9600 7E1',
  lastError: '',
  totalSent: 0,
  totalOk: 0,
  totalExc: 0,
  totalErr: 0,
})

const reqMode = ref('structured') // 'structured' | 'raw'
const rawMode = ref('hex_pdu') // 'hex_pdu' | 'ascii_text' | 'raw_hex'
const rawInput = ref('03 00 00 00 02')
const form = reactive({
  slaveAddr: 1,
  fc: 0x03,
  address: 0,
  quantity: 2,
  singleBit: true,
  singleReg: '100',
  multiBits: '1, 0, 1, 1, 0',
  multiRegs: '100, 200, 300',
  andMask: '0x00F2',
  orMask: '0x0025',
  writeAddress: 0,
  subFunc: 0x0000,
  diagData: '0x1234',
  readDevIdCode: 1,
  objectId: 0,
})

const lastResult = ref(null)
const sending = ref(false)
const byteOrder = ref('ABCD')
const polls = ref([])

const conv = reactive({
  type: 'float32',
  order: 'ABCD',
  value: '25.5',
  r0: '0x41CC',
  r1: '0x0000',
})

const fcGroup = computed(() => RTU_FC_OPTIONS.find((f) => f.code === form.fc)?.group || '')
const isBroadcastBlocked = computed(() => {
  if (reqMode.value !== 'structured' || Number(form.slaveAddr) !== 0) return false
  const allowedWrite = [0x05, 0x06, 0x0f, 0x10, 0x16]
  if (allowedWrite.includes(Number(form.fc))) return false
  if (Number(form.fc) === 0x08 && Number(form.subFunc) === 0x000a) return false
  return true
})
const statusLabel = computed(() => (status.state === 'connected' ? tr(`串口已打开 ${status.portName}`, `Serial Open ${status.portName}`) : tr('未打开串口', 'Serial Closed')))
const rawPlaceholder = computed(() => {
  if (rawMode.value === 'ascii_text') return tr('例如 :010300000002FA\\r\\n 或 :010300000002FF\\r\\n (测 LRC 错)', 'e.g. :010300000002FA\\r\\n or :010300000002FF\\r\\n (LRC error test)')
  if (rawMode.value === 'raw_hex') return tr('例如 3A 30 31 30 33 30 30 30 30 30 30 30 32 46 41 0D 0A', 'e.g. 3A 30 31 30 33 30 30 30 30 30 30 30 32 46 41 0D 0A')
  return tr('例如 03 00 00 00 02（自动封装 : + 从站 + PDU + LRC + CRLF）', 'e.g. 03 00 00 00 02 (auto-wraps : + Slave + PDU + LRC + CRLF)')
})

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 7,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    defaultSlaveAddr: Number.isFinite(Number(config.defaultSlaveAddr)) ? Number(config.defaultSlaveAddr) : 1,
    retries: Number(config.retries) || 0,
    interCharTimeoutMs: Number(config.interCharTimeoutMs) || 1000,
    strictUppercaseRx: Boolean(config.strictUppercaseRx),
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) {
      Object.assign(config, snap.config)
      form.slaveAddr = snap.config.defaultSlaveAddr ?? 1
    }
    if (snap.status) Object.assign(status, snap.status)
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
  } catch (e) {
    ElMessage.error(tr(`加载客户端状态失败: ${formatError(e)}`, `Failed to load client status: ${formatError(e)}`))
  }
}

function parseBoolList(text) {
  return String(text || '')
    .split(/[\s,;，；]+/)
    .filter(Boolean)
    .map((tok) => ['1', 'true', 'on', 'yes'].includes(tok.toLowerCase()))
}

function parseRegList(text) {
  const tokens = String(text || '')
    .split(/[\s,;，；]+/)
    .filter(Boolean)
  const out = []
  for (const t of tokens) {
    const v = parseRegInput(t)
    if (v === null) throw new Error(tr(`非法寄存器值: "${t}"`, `Invalid register value: "${t}"`))
    out.push(v)
  }
  return out
}

async function onSend() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”打开串口', 'Click "Start Connection" at top-right to open the serial port'))
    return
  }
  if (isBroadcastBlocked.value) {
    ElMessage.warning(tr('广播地址 0 仅允许写功能码 (0x05/0x06/0x0F/0x10/0x16) 与 0x08/0x000A 清除计数器，禁止读操作', 'Broadcast 0 only allows write FCs (0x05/0x06/0x0F/0x10/0x16) and 0x08/0x000A Clear Counters; reads are forbidden'))
    return
  }
  sending.value = true
  try {
    if (reqMode.value === 'raw') {
      lastResult.value = await invoke('send_raw', {
        slaveAddr: Number(form.slaveAddr),
        hex: rawInput.value,
        appendFraming: rawMode.value === 'hex_pdu',
        rawMode: rawMode.value,
      })
    } else {
      const payload = {
        slaveAddr: Number(form.slaveAddr),
        fc: Number(form.fc),
        address: Number(form.address) || 0,
        quantity: Number(form.quantity) || 1,
      }
      if (fcGroup.value === 'write_single_bit') {
        payload.boolValues = [form.singleBit]
      } else if (fcGroup.value === 'write_single_reg') {
        const v = parseRegInput(form.singleReg)
        if (v === null) throw new Error(tr('寄存器值非法（支持十进制/0x/0b）', 'Invalid register value (decimal/0x/0b)'))
        payload.regValues = [v]
      } else if (fcGroup.value === 'write_multi_bit') {
        payload.boolValues = parseBoolList(form.multiBits)
        if (!payload.boolValues.length) throw new Error(tr('请填写至少一个线圈值 (1/0)', 'Enter at least one coil value (1/0)'))
      } else if (fcGroup.value === 'write_multi_reg') {
        payload.regValues = parseRegList(form.multiRegs)
        if (!payload.regValues.length) throw new Error(tr('请填写至少一个寄存器值', 'Enter at least one register value'))
      } else if (fcGroup.value === 'mask_write') {
        const am = parseRegInput(form.andMask)
        const om = parseRegInput(form.orMask)
        if (am === null || om === null) throw new Error(tr('掩码格式非法', 'Invalid mask format'))
        payload.andMask = am
        payload.orMask = om
      } else if (fcGroup.value === 'rw_multi_reg') {
        payload.writeAddress = Number(form.writeAddress) || 0
        payload.regValues = parseRegList(form.multiRegs)
        if (!payload.regValues.length) throw new Error(tr('请填写至少一个待写寄存器值', 'Enter at least one register value to write'))
      } else if (fcGroup.value === 'diag') {
        const dv = parseRegInput(form.diagData)
        if (dv === null) throw new Error(tr('诊断数据格式非法', 'Invalid diagnostic data format'))
        payload.subFunc = Number(form.subFunc) || 0
        payload.diagData = dv
      } else if (fcGroup.value === 'dev_id') {
        payload.readDevIdCode = Number(form.readDevIdCode) || 1
        payload.objectId = Number(form.objectId) || 0
      }
      lastResult.value = await invoke('send_request', payload)
    }
    if (lastResult.value?.response?.isException) {
      ElMessage.warning(tr(`收到异常应答 0x${hexByte(lastResult.value.response.exceptionCode)}`, `Received exception 0x${hexByte(lastResult.value.response.exceptionCode)}`))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    sending.value = false
  }
}

async function continueReadDeviceID() {
  if (!lastResult.value?.response?.moreFollows) return
  form.fc = 0x2b
  form.objectId = lastResult.value.response.nextObjectId
  reqMode.value = 'structured'
  await onSend()
}

const decodedRegRows = computed(() => {
  const rsp = lastResult.value?.response
  if (!rsp?.registers?.length) return []
  const base = rsp.startAddress || 0
  return rsp.registers.map((val, idx) => {
    let pair = '-'
    if (idx + 1 < rsp.registers.length) {
      const d = decodePair(val, rsp.registers[idx + 1], byteOrder.value)
      pair = `F32=${d.float32} | U32=${d.uint32} | I32=${d.int32}`
    }
    return {
      addr: base + idx,
      u16: val,
      i16: toInt16(val),
      hex: toHex16(val),
      bin: toBin16(val),
      pair,
    }
  })
})

async function onClearStats() {
  await invoke('clear_stats')
}

function addPollTask() {
  polls.value.push({
    id: `ascii-poll-${Date.now()}`,
    name: `${tr('任务', 'Task ')}${polls.value.length + 1}`,
    enabled: false,
    slaveAddr: config.defaultSlaveAddr || 1,
    fc: 0x03,
    address: 0,
    quantity: 4,
    intervalMs: 1000,
    okCount: 0,
    excCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
  })
}

async function savePolls() {
  try {
    const clean = polls.value.map((t) => ({
      id: t.id,
      name: t.name,
      enabled: !!t.enabled,
      slaveAddr: Number(t.slaveAddr) || 1,
      fc: Number(t.fc),
      address: Number(t.address) || 0,
      quantity: Number(t.quantity) || 1,
      intervalMs: Number(t.intervalMs) || 1000,
    }))
    polls.value = await invoke('set_poll_tasks', clean)
    ElMessage.success(tr('轮询任务已保存并生效', 'Poll tasks saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((t) => { t.enabled = enabled })
  await savePolls()
}

function previewPollValues(row) {
  if (row.lastRegs?.length) return row.lastRegs.join(', ')
  if (row.lastBits?.length) return row.lastBits.map((b) => (b ? '1' : '0')).join(' ')
  return row.lastValue || '-'
}

async function exportPolls() {
  const clean = polls.value.map(({ id, name, enabled, slaveAddr, fc, address, quantity, intervalMs }) => ({
    id, name, enabled, slaveAddr, fc, address, quantity, intervalMs,
  }))
  const saved = await saveTextFile('modbus-ascii-poll-tasks.json', JSON.stringify(clean, null, 2))
  if (saved) ElMessage.success(tr(`已导出到 ${saved}`, `Exported to ${saved}`))
}

async function importPolls() {
  try {
    const text = await openTextFile(tr('导入轮询任务 JSON', 'Import Poll Tasks JSON'), '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = await invoke('set_poll_tasks', list)
    ElMessage.success(tr('已导入轮询任务', 'Poll tasks imported'))
  } catch (e) {
    ElMessage.error(tr(`导入失败: ${formatError(e)}`, `Import failed: ${formatError(e)}`))
  }
}

function encodeConv() {
  const regs = encodeValueToRegs(conv.value, conv.type, conv.order)
  if (!regs) {
    ElMessage.warning(tr('请输入合法数值', 'Enter a valid numeric value'))
    return
  }
  conv.r0 = toHex16(regs[0])
  conv.r1 = toHex16(regs[1])
}

function decodeConv() {
  const a = parseRegInput(conv.r0)
  const b = parseRegInput(conv.r1)
  if (a === null || b === null) {
    ElMessage.warning(tr('请输入合法的 16 位寄存器值', 'Enter valid 16-bit register values'))
    return
  }
  const d = decodePair(a, b, conv.order)
  conv.value = String(d[conv.type])
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('modbus-ascii:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('modbus-ascii:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Manual Request -->
    <el-tab-pane :label="tr('连接与手动调试', 'Connection & Manual Debug')" name="manual">
      <div style="overflow: auto; padding-right: 4px">
        <!-- Serial Connection Bar (pure serial, NO transport dropdown) -->
        <div class="section-card" style="padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <SerialConfigBar
              v-model="config"
              :disabled="running"
              show-timeout
            />
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group" style="flex-wrap: wrap">
              <span class="status-pill" :class="{ running: status.state === 'connected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span class="muted">{{ tr('默认从站', 'Default Slave') }}</span>
              <el-input-number v-model="config.defaultSlaveAddr" :min="0" :max="247" :disabled="running" controls-position="right" size="small" style="width: 72px" />
              <span class="muted">{{ tr('重试', 'Retries') }}</span>
              <el-input-number v-model="config.retries" :min="0" :max="10" :disabled="running" controls-position="right" size="small" style="width: 66px" />
              <span class="muted">{{ tr('字符超时(ms)', 'Char Timeout(ms)') }}</span>
              <el-input-number v-model="config.interCharTimeoutMs" :min="100" :max="10000" :step="100" :disabled="running" controls-position="right" size="small" style="width: 92px" />
              <el-checkbox v-model="config.strictUppercaseRx" :disabled="running" size="small">{{ tr('严格大写RX', 'Strict Uppercase RX') }}</el-checkbox>
              <span class="muted mono">{{ tr('发送:', 'TX:') }} <strong>{{ status.totalSent }}</strong></span>
              <span class="muted mono">{{ tr('正常:', 'OK:') }} <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">{{ tr('异常应答:', 'Exc:') }} <strong style="color: var(--warn)">{{ status.totalExc }}</strong></span>
              <span class="muted mono">{{ tr('错误/超时:', 'Err/TO:') }} <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
            </div>
            <div class="toolbar-group">
              <span v-if="status.lastError && running" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
              <el-button @click="onClearStats">{{ tr('清零统计', 'Reset Stats') }}</el-button>
            </div>
          </div>
        </div>

        <!-- Request Builder -->
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('构造请求', 'Build Request') }}</span>
            <el-radio-group v-model="reqMode" size="small">
              <el-radio-button value="structured">{{ tr('标准/串口功能码 (16种)', 'Standard/Serial FCs (16)') }}</el-radio-button>
              <el-radio-button value="raw">{{ tr('自定义帧 (PDU HEX / ASCII 文本 / 原始 HEX)', 'Custom Frame (PDU HEX / ASCII / Raw HEX)') }}</el-radio-button>
            </el-radio-group>
          </div>

          <template v-if="reqMode === 'structured'">
            <el-form inline label-width="96px">
              <el-form-item :label="tr('从站地址', 'Slave Addr')">
                <el-input-number v-model="form.slaveAddr" :min="0" :max="247" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item :label="tr('功能码', 'Func Code')">
                <el-select v-model="form.fc" style="width: 278px">
                  <el-option v-for="fc in rtuFcOptions" :key="fc.code" :value="fc.code" :label="fc.label" />
                </el-select>
              </el-form-item>

              <el-form-item
                v-if="fcGroup !== 'dev_id' && fcGroup !== 'diag' && fcGroup !== 'serial_none'"
                :label="fcGroup === 'rw_multi_reg' ? tr('读地址', 'Read Addr') : fcGroup === 'fifo' ? tr('指针地址', 'Pointer Addr') : tr('起始地址', 'Start Addr')"
              >
                <el-input-number v-model="form.address" :min="0" :max="65535" controls-position="right" style="width: 100px" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'read_bit' || fcGroup === 'read_reg' || fcGroup === 'rw_multi_reg'" :label="fcGroup === 'rw_multi_reg' ? tr('读数量', 'Read Qty') : tr('数量', 'Quantity')">
                <el-input-number
                  v-model="form.quantity"
                  :min="1"
                  :max="fcGroup === 'read_bit' ? 2000 : 125"
                  controls-position="right"
                  style="width: 96px"
                />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'write_single_bit'" :label="tr('线圈值', 'Coil Value')">
                <el-switch v-model="form.singleBit" active-text="ON (0xFF00)" inactive-text="OFF (0x0000)" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'write_single_reg'" :label="tr('写入值', 'Write Value')">
                <el-input v-model="form.singleReg" :placeholder="tr('十进制 / 0x1234 / 0b...', 'dec / 0x1234 / 0b...')" style="width: 165px" class="mono" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'mask_write'" :label="tr('AND 掩码', 'AND Mask')">
                <el-input v-model="form.andMask" style="width: 110px" class="mono" />
              </el-form-item>
              <el-form-item v-if="fcGroup === 'mask_write'" :label="tr('OR 掩码', 'OR Mask')">
                <el-input v-model="form.orMask" style="width: 110px" class="mono" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'rw_multi_reg'" :label="tr('写地址', 'Write Addr')">
                <el-input-number v-model="form.writeAddress" :min="0" :max="65535" controls-position="right" style="width: 100px" />
              </el-form-item>

              <template v-if="fcGroup === 'diag'">
                <el-form-item :label="tr('子功能', 'Sub-Func')">
                  <el-select v-model="form.subFunc" style="width: 225px">
                    <el-option v-for="d in diagSubOptions" :key="d.value" :value="d.value" :label="d.label" />
                  </el-select>
                </el-form-item>
                <el-form-item :label="tr('数据字', 'Data Word')">
                  <el-input v-model="form.diagData" style="width: 105px" class="mono" />
                </el-form-item>
              </template>

              <template v-if="fcGroup === 'dev_id'">
                <el-form-item :label="tr('访问级别', 'Read Code')">
                  <el-select v-model="form.readDevIdCode" style="width: 210px">
                    <el-option :value="1" :label="tr('01 基本标识 (流式)', '01 Basic ID (stream)')" />
                    <el-option :value="2" :label="tr('02 常规标识 (流式)', '02 Regular ID (stream)')" />
                    <el-option :value="3" :label="tr('03 扩展标识 (流式)', '03 Extended ID (stream)')" />
                    <el-option :value="4" :label="tr('04 单个对象访问', '04 Specific Object')" />
                  </el-select>
                </el-form-item>
                <el-form-item label="Object ID">
                  <el-input-number v-model="form.objectId" :min="0" :max="255" controls-position="right" style="width: 88px" />
                </el-form-item>
              </template>
            </el-form>

            <div v-if="fcGroup === 'write_multi_bit'" style="margin: 6px 0">
              <div class="muted" style="margin-bottom: 4px">{{ tr('线圈值序列（逗号/空格分隔，1/0/true/false，最多 1968 个）：', 'Coil values (comma/space separated, 1/0/true/false, max 1968):') }}</div>
              <el-input v-model="form.multiBits" class="mono" />
            </div>

            <div v-if="fcGroup === 'write_multi_reg' || fcGroup === 'rw_multi_reg'" style="margin: 6px 0">
              <div class="muted" style="margin-bottom: 4px">{{ tr('待写寄存器值序列（十进制 / 0x 十六进制，逗号或空格分隔）：', 'Register values to write (decimal / 0x hex, comma or space separated):') }}</div>
              <el-input v-model="form.multiRegs" class="mono" />
            </div>
          </template>

          <template v-else>
            <el-form inline>
              <el-form-item :label="tr('模式', 'Mode')">
                <el-select v-model="rawMode" style="width: 195px">
                  <el-option value="hex_pdu" :label="tr('PDU HEX (自动封装)', 'PDU HEX (auto-wrap)')" />
                  <el-option value="ascii_text" :label="tr('ASCII 文本 (直发)', 'ASCII Text (raw)')" />
                  <el-option value="raw_hex" :label="tr('原始字节 HEX (直发)', 'Raw Bytes HEX (raw)')" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="rawMode === 'hex_pdu'" :label="tr('从站地址', 'Slave Addr')">
                <el-input-number v-model="form.slaveAddr" :min="0" :max="247" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item :label="tr('内容', 'Payload')">
                <el-input v-model="rawInput" :placeholder="rawPlaceholder" style="width: 410px" class="mono" />
              </el-form-item>
            </el-form>
          </template>

          <div style="margin-top: 8px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
            <el-button type="primary" :icon="Promotion" :loading="sending" :disabled="isBroadcastBlocked" @click="onSend">{{ tr('发送请求', 'Send Request') }}</el-button>
            <el-tag v-if="isBroadcastBlocked" type="danger" effect="plain">{{ tr('广播地址 0 禁止读操作（仅允许 0x05/0x06/0x0F/0x10/0x16 及 0x08/0x000A）', 'Broadcast 0 forbids reads (only 0x05/0x06/0x0F/0x10/0x16 and 0x08/0x000A)') }}</el-tag>
            <span class="muted">{{ tr('发送严格使用大写 ASCII HEX + LRC + CRLF；从站地址 0 为广播写且不应答。', 'TX strictly uses uppercase ASCII HEX + LRC + CRLF; slave 0 is broadcast write with no reply.') }}</span>
          </div>
        </div>

        <!-- Response Result -->
        <div v-if="lastResult && lastResult.response" class="section-card">
          <div class="section-title">
            <div class="toolbar-group">
              <span>{{ tr('最近一次应答', 'Latest Response') }}</span>
              <el-tag :type="lastResult.response.isException ? 'warning' : lastResult.broadcast ? 'info' : 'success'" effect="dark">
                {{ lastResult.broadcast ? tr('广播已发送', 'Broadcast Sent') : lastResult.response.isException ? tr(`异常应答 0x${hexByte(lastResult.response.exceptionCode)}`, `Exception 0x${hexByte(lastResult.response.exceptionCode)}`) : tr('正常应答', 'OK') }}
              </el-tag>
              <span class="muted mono">Slave={{ lastResult.slaveAddr }}</span>
              <span v-if="lastResult.lrcHex" class="muted mono">LRC=0x{{ lastResult.lrcHex }}</span>
              <span class="muted mono">{{ tr('耗时=', 'RTT=') }}{{ (lastResult.latencyMs ?? 0).toFixed(2) }}ms</span>
              <span class="muted mono">{{ tr('尝试=', 'Attempts=') }}{{ lastResult.attempts ?? 1 }}</span>
            </div>
            <div v-if="decodedRegRows.length" class="toolbar-group">
              <span class="muted">{{ tr('32位字节序:', '32-bit Order:') }}</span>
              <el-select v-model="byteOrder" style="width: 112px" size="small">
                <el-option v-for="o in BYTE_ORDERS" :key="o.value" :value="o.value" :label="o.value" />
              </el-select>
            </div>
          </div>

          <el-alert
            v-if="lastResult.response.isException"
            type="warning"
            show-icon
            :closable="false"
            :title="tr(`异常码 0x${hexByte(lastResult.response.exceptionCode)}: ${lastResult.response.exceptionName}`, `Exception 0x${hexByte(lastResult.response.exceptionCode)}: ${lastResult.response.exceptionName}`)"
            style="margin-bottom: 8px"
          />

          <el-alert
            v-else-if="lastResult.response.summary"
            :type="lastResult.broadcast ? 'info' : 'success'"
            show-icon
            :closable="false"
            :title="lastResult.response.summary"
            style="margin-bottom: 8px"
          />

          <div v-if="lastResult.response.bits?.length" class="bit-grid" style="margin-bottom: 8px">
            <div v-for="(b, idx) in lastResult.response.bits" :key="idx" class="bit-chip" :class="{ on: b }">
              <span class="addr">{{ tr('地址', 'Addr') }} {{ (lastResult.response.startAddress || 0) + idx }}</span>
              <span class="state">{{ b ? 'ON (1)' : 'OFF (0)' }}</span>
            </div>
          </div>

          <el-table v-if="decodedRegRows.length" :data="decodedRegRows" size="small" border stripe max-height="220" style="margin-bottom: 8px">
            <el-table-column prop="addr" :label="tr('地址', 'Addr')" width="80" class-name="mono" />
            <el-table-column prop="u16" label="UINT16" width="90" class-name="mono" />
            <el-table-column prop="i16" label="INT16" width="90" class-name="mono" />
            <el-table-column prop="hex" label="HEX" width="90" class-name="mono" />
            <el-table-column prop="bin" label="BIN" width="175" class-name="mono" />
            <el-table-column prop="pair" :label="tr(`相邻32位组合 (${byteOrder})`, `32-bit Pair (${byteOrder})`)" min-width="240" class-name="mono" />
          </el-table>

          <template v-if="lastResult.response.deviceObjects?.length">
            <div class="toolbar" style="margin-bottom: 6px">
              <span class="muted mono">
                ConformityLevel: 0x{{ hexByte(lastResult.response.conformityLevel) }}
                | MoreFollows: {{ Boolean(lastResult.response.moreFollows) }}
                | NextObjectID: 0x{{ hexByte(lastResult.response.nextObjectId) }}
              </span>
              <el-button v-if="lastResult.response.moreFollows" type="primary" size="small" @click="continueReadDeviceID">
                {{ tr(`继续读取下一段 (ObjectID=0x${hexByte(lastResult.response.nextObjectId)})`, `Read Next Chunk (ObjectID=0x${hexByte(lastResult.response.nextObjectId)})`) }}
              </el-button>
            </div>
            <el-table :data="lastResult.response.deviceObjects" size="small" border style="margin-bottom: 8px">
              <el-table-column label="Object ID" width="90" class-name="mono">
                <template #default="{ row }">0x{{ hexByte(row.id) }}</template>
              </el-table-column>
              <el-table-column :label="tr('对象名', 'Object Name')" width="180" class-name="mono">
                <template #default="{ row }">{{ deviceObjName(row.id) }}</template>
              </el-table-column>
              <el-table-column prop="value" :label="tr('ASCII 值', 'ASCII Value')" min-width="220" />
            </el-table>
          </template>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 6px">
            <div><div class="muted" style="margin-bottom: 3px">{{ tr('TX ASCII 文本:', 'TX ASCII Text:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqAscii || '-' }}</div></div>
            <div><div class="muted" style="margin-bottom: 3px">{{ tr('RX ASCII 文本:', 'RX ASCII Text:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspAscii || tr('(无应答)', '(no response)') }}</div></div>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
            <div><div class="muted" style="margin-bottom: 3px">{{ tr('TX 线缆 HEX:', 'TX Wire HEX:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex || '-' }}</div></div>
            <div><div class="muted" style="margin-bottom: 3px">{{ tr('RX 线缆 HEX:', 'RX Wire HEX:') }}</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || tr('(无应答)', '(no response)') }}</div></div>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Polling Tasks -->
    <el-tab-pane :label="tr('周期轮询', 'Polling Tasks')" name="polls">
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
        <el-table :data="polls" height="100%" border stripe :empty-text="tr('暂无轮询任务', 'No polling tasks')">
          <el-table-column :label="tr('启用', 'On')" width="58" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名称', 'Task Name')" width="135">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column :label="tr('从站', 'Slave')" width="72">
            <template #default="{ row }"><el-input-number v-model="row.slaveAddr" :min="1" :max="247" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('功能码', 'Func Code')" width="175">
            <template #default="{ row }">
              <el-select v-model="row.fc" style="width: 100%">
                <el-option :value="1" :label="tr('0x01 读线圈', '0x01 Read Coils')" />
                <el-option :value="2" :label="tr('0x02 读离散输入', '0x02 Read Discrete')" />
                <el-option :value="3" :label="tr('0x03 读保持寄存器', '0x03 Read Holding')" />
                <el-option :value="4" :label="tr('0x04 读输入寄存器', '0x04 Read Input')" />
                <el-option :value="7" :label="tr('0x07 读异常状态', '0x07 Exception Status')" />
                <el-option :value="11" :label="tr('0x0B 事件计数', '0x0B Event Counter')" />
                <el-option :value="17" :label="tr('0x11 报告从站ID', '0x11 Report Server ID')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="tr('地址', 'Address')" width="84">
            <template #default="{ row }"><el-input-number v-model="row.address" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('数量', 'Qty')" width="78">
            <template #default="{ row }"><el-input-number v-model="row.quantity" :min="1" :max="row.fc <= 2 ? 2000 : 125" :disabled="row.fc > 4" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="104">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="100" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column :label="tr('成功/异常/错误', 'OK / Exc / Err')" width="115" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> /
              <span style="color: var(--warn)">{{ row.excCount || 0 }}</span> /
              <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'RTT')" width="72" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="240" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; overflow-wrap: anywhere; line-height: 1.45">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ previewPollValues(row) }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="50" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="polls.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Tools & Quick Reference -->
    <el-tab-pane :label="tr('字节序转换与协议速查', 'Byte Order & Quick Ref')" name="tools">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">{{ tr('32位数值 ↔ 双寄存器互转工具', '32-bit Value ↔ Dual Register Converter') }}</div>
          <el-form inline>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="conv.type" style="width: 110px">
                <el-option value="float32" label="Float32" />
                <el-option value="uint32" label="Uint32" />
                <el-option value="int32" label="Int32" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('字节序', 'Byte Order')">
              <el-select v-model="conv.order" style="width: 205px">
                <el-option v-for="o in byteOrders" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('数值', 'Value')">
              <el-input v-model="conv.value" style="width: 140px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="encodeConv">{{ tr('编码 → 寄存器', 'Encode → Regs') }}</el-button>
            </el-form-item>
            <el-form-item label="Reg[0]">
              <el-input v-model="conv.r0" style="width: 100px" class="mono" />
            </el-form-item>
            <el-form-item label="Reg[1]">
              <el-input v-model="conv.r1" style="width: 100px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button @click="decodeConv">{{ tr('解码 → 数值', 'Decode → Value') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('Modbus-ASCII 协议速查 (Serial Line V1.02 §2.5.2)', 'Modbus-ASCII Quick Reference (Serial Line V1.02 §2.5.2)') }}</div>
          <div class="hex-box" style="margin-bottom: 10px; font-size: 11.5px">
            <template v-if="tr('zh', 'en') === 'en'">
              ADU (≤513 chars) = ':' (0x3A) + HEX(SlaveAddr 1B + PDU ≤253B + LRC 1B) + CR LF (0x0D 0x0A)<br />
              Default serial: 9600 7E1 (even, 10-bit; 7N2 for no parity) | LRC = two's complement uint8(-sum), verify sum+LRC == 0 | Max inter-char gap: 1s | Example: :010300000002FA&lt;CR&gt;&lt;LF&gt;
            </template>
            <template v-else>
              ADU (≤513 字符) = ':' (0x3A) + HEX(SlaveAddr 1B + PDU ≤253B + LRC 1B) + CR LF (0x0D 0x0A)<br />
              默认串口: 9600 7E1 (偶校验, 10-bit; 无校验需 7N2) | LRC = 二进制累加和的二补码 uint8(-sum), 验证 sum+LRC == 0 | 字符间最大间隔: 1s | 示例: :010300000002FA&lt;CR&gt;&lt;LF&gt;
            </template>
          </div>
          <el-table :data="quickRefRows" border size="small">
            <el-table-column prop="fc" :label="tr('功能码', 'FC')" width="110" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" width="215" />
            <el-table-column prop="limit" :label="tr('规范上限 / 取值', 'Spec Limit / Range')" width="205" class-name="mono" />
            <el-table-column prop="note" :label="tr('说明', 'Notes')" min-width="220" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
