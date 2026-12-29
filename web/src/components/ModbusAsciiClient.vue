<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion, Download, Upload } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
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
const statusLabel = computed(() => (status.state === 'connected' ? `串口已打开 ${status.portName}` : '未打开串口'))
const rawPlaceholder = computed(() => {
  if (rawMode.value === 'ascii_text') return '例如 :010300000002FA\\r\\n 或 :010300000002FF\\r\\n (测 LRC 错)'
  if (rawMode.value === 'raw_hex') return '例如 3A 30 31 30 33 30 30 30 30 30 30 30 32 46 41 0D 0A'
  return '例如 03 00 00 00 02（自动封装 : + 从站 + PDU + LRC + CRLF）'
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
    ElMessage.error(`加载客户端状态失败: ${formatError(e)}`)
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
    if (v === null) throw new Error(`非法寄存器值: "${t}"`)
    out.push(v)
  }
  return out
}

async function onSend() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角“启动连接”打开串口')
    return
  }
  if (isBroadcastBlocked.value) {
    ElMessage.warning('广播地址 0 仅允许写功能码 (0x05/0x06/0x0F/0x10/0x16) 与 0x08/0x000A 清除计数器，禁止读操作')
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
        if (v === null) throw new Error('寄存器值非法（支持十进制/0x/0b）')
        payload.regValues = [v]
      } else if (fcGroup.value === 'write_multi_bit') {
        payload.boolValues = parseBoolList(form.multiBits)
        if (!payload.boolValues.length) throw new Error('请填写至少一个线圈值 (1/0)')
      } else if (fcGroup.value === 'write_multi_reg') {
        payload.regValues = parseRegList(form.multiRegs)
        if (!payload.regValues.length) throw new Error('请填写至少一个寄存器值')
      } else if (fcGroup.value === 'mask_write') {
        const am = parseRegInput(form.andMask)
        const om = parseRegInput(form.orMask)
        if (am === null || om === null) throw new Error('掩码格式非法')
        payload.andMask = am
        payload.orMask = om
      } else if (fcGroup.value === 'rw_multi_reg') {
        payload.writeAddress = Number(form.writeAddress) || 0
        payload.regValues = parseRegList(form.multiRegs)
        if (!payload.regValues.length) throw new Error('请填写至少一个待写寄存器值')
      } else if (fcGroup.value === 'diag') {
        const dv = parseRegInput(form.diagData)
        if (dv === null) throw new Error('诊断数据格式非法')
        payload.subFunc = Number(form.subFunc) || 0
        payload.diagData = dv
      } else if (fcGroup.value === 'dev_id') {
        payload.readDevIdCode = Number(form.readDevIdCode) || 1
        payload.objectId = Number(form.objectId) || 0
      }
      lastResult.value = await invoke('send_request', payload)
    }
    if (lastResult.value?.response?.isException) {
      ElMessage.warning(`收到异常应答 0x${hexByte(lastResult.value.response.exceptionCode)}`)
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
    name: `任务${polls.value.length + 1}`,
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
    ElMessage.success('轮询任务已保存并生效')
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
  if (saved) ElMessage.success(`已导出到 ${saved}`)
}

async function importPolls() {
  try {
    const text = await openTextFile('导入轮询任务 JSON', '*.json')
    if (!text) return
    const list = JSON.parse(text)
    polls.value = await invoke('set_poll_tasks', list)
    ElMessage.success('已导入轮询任务')
  } catch (e) {
    ElMessage.error(`导入失败: ${formatError(e)}`)
  }
}

function encodeConv() {
  const regs = encodeValueToRegs(conv.value, conv.type, conv.order)
  if (!regs) {
    ElMessage.warning('请输入合法数值')
    return
  }
  conv.r0 = toHex16(regs[0])
  conv.r1 = toHex16(regs[1])
}

function decodeConv() {
  const a = parseRegInput(conv.r0)
  const b = parseRegInput(conv.r1)
  if (a === null || b === null) {
    ElMessage.warning('请输入合法的 16 位寄存器值')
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
    <el-tab-pane label="连接与手动调试" name="manual">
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
              <span class="muted">默认从站</span>
              <el-input-number v-model="config.defaultSlaveAddr" :min="0" :max="247" :disabled="running" controls-position="right" size="small" style="width: 72px" />
              <span class="muted">重试</span>
              <el-input-number v-model="config.retries" :min="0" :max="10" :disabled="running" controls-position="right" size="small" style="width: 66px" />
              <span class="muted">字符超时(ms)</span>
              <el-input-number v-model="config.interCharTimeoutMs" :min="100" :max="10000" :step="100" :disabled="running" controls-position="right" size="small" style="width: 92px" />
              <el-checkbox v-model="config.strictUppercaseRx" :disabled="running" size="small">严格大写RX</el-checkbox>
              <span class="muted mono">发送: <strong>{{ status.totalSent }}</strong></span>
              <span class="muted mono">正常: <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">异常应答: <strong style="color: var(--warn)">{{ status.totalExc }}</strong></span>
              <span class="muted mono">错误/超时: <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
            </div>
            <div class="toolbar-group">
              <span v-if="status.lastError && running" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
              <el-button @click="onClearStats">清零统计</el-button>
            </div>
          </div>
        </div>

        <!-- Request Builder -->
        <div class="section-card">
          <div class="section-title">
            <span>构造请求</span>
            <el-radio-group v-model="reqMode" size="small">
              <el-radio-button value="structured">标准/串口功能码 (16种)</el-radio-button>
              <el-radio-button value="raw">自定义帧 (PDU HEX / ASCII 文本 / 原始 HEX)</el-radio-button>
            </el-radio-group>
          </div>

          <template v-if="reqMode === 'structured'">
            <el-form inline label-width="76px">
              <el-form-item label="从站地址">
                <el-input-number v-model="form.slaveAddr" :min="0" :max="247" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item label="功能码">
                <el-select v-model="form.fc" style="width: 268px">
                  <el-option v-for="fc in RTU_FC_OPTIONS" :key="fc.code" :value="fc.code" :label="fc.label" />
                </el-select>
              </el-form-item>

              <el-form-item
                v-if="fcGroup !== 'dev_id' && fcGroup !== 'diag' && fcGroup !== 'serial_none'"
                :label="fcGroup === 'rw_multi_reg' ? '读地址' : fcGroup === 'fifo' ? '指针地址' : '起始地址'"
              >
                <el-input-number v-model="form.address" :min="0" :max="65535" controls-position="right" style="width: 100px" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'read_bit' || fcGroup === 'read_reg' || fcGroup === 'rw_multi_reg'" :label="fcGroup === 'rw_multi_reg' ? '读数量' : '数量'">
                <el-input-number
                  v-model="form.quantity"
                  :min="1"
                  :max="fcGroup === 'read_bit' ? 2000 : 125"
                  controls-position="right"
                  style="width: 96px"
                />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'write_single_bit'" label="线圈值">
                <el-switch v-model="form.singleBit" active-text="ON (0xFF00)" inactive-text="OFF (0x0000)" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'write_single_reg'" label="写入值">
                <el-input v-model="form.singleReg" placeholder="十进制 / 0x1234 / 0b..." style="width: 160px" class="mono" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'mask_write'" label="AND 掩码">
                <el-input v-model="form.andMask" style="width: 110px" class="mono" />
              </el-form-item>
              <el-form-item v-if="fcGroup === 'mask_write'" label="OR 掩码">
                <el-input v-model="form.orMask" style="width: 110px" class="mono" />
              </el-form-item>

              <el-form-item v-if="fcGroup === 'rw_multi_reg'" label="写地址">
                <el-input-number v-model="form.writeAddress" :min="0" :max="65535" controls-position="right" style="width: 100px" />
              </el-form-item>

              <template v-if="fcGroup === 'diag'">
                <el-form-item label="子功能">
                  <el-select v-model="form.subFunc" style="width: 195px">
                    <el-option v-for="d in DIAG_SUB_OPTIONS" :key="d.value" :value="d.value" :label="d.label" />
                  </el-select>
                </el-form-item>
                <el-form-item label="数据字">
                  <el-input v-model="form.diagData" style="width: 105px" class="mono" />
                </el-form-item>
              </template>

              <template v-if="fcGroup === 'dev_id'">
                <el-form-item label="访问级别">
                  <el-select v-model="form.readDevIdCode" style="width: 180px">
                    <el-option :value="1" label="01 基本标识 (流式)" />
                    <el-option :value="2" label="02 常规标识 (流式)" />
                    <el-option :value="3" label="03 扩展标识 (流式)" />
                    <el-option :value="4" label="04 单个对象访问" />
                  </el-select>
                </el-form-item>
                <el-form-item label="Object ID">
                  <el-input-number v-model="form.objectId" :min="0" :max="255" controls-position="right" style="width: 88px" />
                </el-form-item>
              </template>
            </el-form>

            <div v-if="fcGroup === 'write_multi_bit'" style="margin: 6px 0">
              <div class="muted" style="margin-bottom: 4px">线圈值序列（逗号/空格分隔，1/0/true/false，最多 1968 个）：</div>
              <el-input v-model="form.multiBits" class="mono" />
            </div>

            <div v-if="fcGroup === 'write_multi_reg' || fcGroup === 'rw_multi_reg'" style="margin: 6px 0">
              <div class="muted" style="margin-bottom: 4px">待写寄存器值序列（十进制 / 0x 十六进制，逗号或空格分隔）：</div>
              <el-input v-model="form.multiRegs" class="mono" />
            </div>
          </template>

          <template v-else>
            <el-form inline>
              <el-form-item label="模式">
                <el-select v-model="rawMode" style="width: 170px">
                  <el-option value="hex_pdu" label="PDU HEX (自动封装)" />
                  <el-option value="ascii_text" label="ASCII 文本 (直发)" />
                  <el-option value="raw_hex" label="原始字节 HEX (直发)" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="rawMode === 'hex_pdu'" label="从站地址">
                <el-input-number v-model="form.slaveAddr" :min="0" :max="247" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item label="内容">
                <el-input v-model="rawInput" :placeholder="rawPlaceholder" style="width: 410px" class="mono" />
              </el-form-item>
            </el-form>
          </template>

          <div style="margin-top: 8px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
            <el-button type="primary" :icon="Promotion" :loading="sending" :disabled="isBroadcastBlocked" @click="onSend">发送请求</el-button>
            <el-tag v-if="isBroadcastBlocked" type="danger" effect="plain">广播地址 0 禁止读操作（仅允许 0x05/0x06/0x0F/0x10/0x16 及 0x08/0x000A）</el-tag>
            <span class="muted">发送严格使用大写 ASCII HEX + LRC + CRLF；从站地址 0 为广播写且不应答。</span>
          </div>
        </div>

        <!-- Response Result -->
        <div v-if="lastResult && lastResult.response" class="section-card">
          <div class="section-title">
            <div class="toolbar-group">
              <span>最近一次应答</span>
              <el-tag :type="lastResult.response.isException ? 'warning' : lastResult.broadcast ? 'info' : 'success'" effect="dark">
                {{ lastResult.broadcast ? '广播已发送' : lastResult.response.isException ? `异常应答 0x${hexByte(lastResult.response.exceptionCode)}` : '正常应答' }}
              </el-tag>
              <span class="muted mono">Slave={{ lastResult.slaveAddr }}</span>
              <span v-if="lastResult.lrcHex" class="muted mono">LRC=0x{{ lastResult.lrcHex }}</span>
              <span class="muted mono">耗时={{ (lastResult.latencyMs ?? 0).toFixed(2) }}ms</span>
              <span class="muted mono">尝试={{ lastResult.attempts ?? 1 }}</span>
            </div>
            <div v-if="decodedRegRows.length" class="toolbar-group">
              <span class="muted">32位字节序:</span>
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
            :title="`异常码 0x${hexByte(lastResult.response.exceptionCode)}: ${lastResult.response.exceptionName}`"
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
              <span class="addr">地址 {{ (lastResult.response.startAddress || 0) + idx }}</span>
              <span class="state">{{ b ? 'ON (1)' : 'OFF (0)' }}</span>
            </div>
          </div>

          <el-table v-if="decodedRegRows.length" :data="decodedRegRows" size="small" border stripe max-height="220" style="margin-bottom: 8px">
            <el-table-column prop="addr" label="地址" width="80" class-name="mono" />
            <el-table-column prop="u16" label="UINT16" width="90" class-name="mono" />
            <el-table-column prop="i16" label="INT16" width="90" class-name="mono" />
            <el-table-column prop="hex" label="HEX" width="90" class-name="mono" />
            <el-table-column prop="bin" label="BIN" width="175" class-name="mono" />
            <el-table-column prop="pair" :label="`相邻32位组合 (${byteOrder})`" min-width="240" class-name="mono" />
          </el-table>

          <template v-if="lastResult.response.deviceObjects?.length">
            <div class="toolbar" style="margin-bottom: 6px">
              <span class="muted mono">
                ConformityLevel: 0x{{ hexByte(lastResult.response.conformityLevel) }}
                | MoreFollows: {{ Boolean(lastResult.response.moreFollows) }}
                | NextObjectID: 0x{{ hexByte(lastResult.response.nextObjectId) }}
              </span>
              <el-button v-if="lastResult.response.moreFollows" type="primary" size="small" @click="continueReadDeviceID">
                继续读取下一段 (ObjectID=0x{{ hexByte(lastResult.response.nextObjectId) }})
              </el-button>
            </div>
            <el-table :data="lastResult.response.deviceObjects" size="small" border style="margin-bottom: 8px">
              <el-table-column label="Object ID" width="90" class-name="mono">
                <template #default="{ row }">0x{{ hexByte(row.id) }}</template>
              </el-table-column>
              <el-table-column label="对象名" width="180" class-name="mono">
                <template #default="{ row }">{{ deviceObjName(row.id) }}</template>
              </el-table-column>
              <el-table-column prop="value" label="ASCII 值" min-width="220" />
            </el-table>
          </template>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 6px">
            <div><div class="muted" style="margin-bottom: 3px">TX ASCII 文本:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqAscii || '-' }}</div></div>
            <div><div class="muted" style="margin-bottom: 3px">RX ASCII 文本:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspAscii || '(无应答)' }}</div></div>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
            <div><div class="muted" style="margin-bottom: 3px">TX 线缆 HEX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex || '-' }}</div></div>
            <div><div class="muted" style="margin-bottom: 3px">RX 线缆 HEX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || '(无应答)' }}</div></div>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Polling Tasks -->
    <el-tab-pane label="周期轮询" name="polls">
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
        <el-table :data="polls" height="100%" border stripe empty-text="暂无轮询任务">
          <el-table-column label="启用" width="58" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column label="任务名称" width="135">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column label="从站" width="72">
            <template #default="{ row }"><el-input-number v-model="row.slaveAddr" :min="1" :max="247" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="功能码" width="150">
            <template #default="{ row }">
              <el-select v-model="row.fc" style="width: 100%">
                <el-option :value="1" label="0x01 读线圈" />
                <el-option :value="2" label="0x02 读离散输入" />
                <el-option :value="3" label="0x03 读保持寄存器" />
                <el-option :value="4" label="0x04 读输入寄存器" />
                <el-option :value="7" label="0x07 读异常状态" />
                <el-option :value="11" label="0x0B 事件计数" />
                <el-option :value="17" label="0x11 报告从站ID" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="地址" width="84">
            <template #default="{ row }"><el-input-number v-model="row.address" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="数量" width="78">
            <template #default="{ row }"><el-input-number v-model="row.quantity" :min="1" :max="row.fc <= 2 ? 2000 : 125" :disabled="row.fc > 4" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="周期(ms)" width="90">
            <template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :max="60000" :step="100" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="成功/异常/错误" width="110" align="center" class-name="mono">
            <template #default="{ row }">
              <span style="color: var(--ok)">{{ row.okCount || 0 }}</span> /
              <span style="color: var(--warn)">{{ row.excCount || 0 }}</span> /
              <span style="color: var(--err)">{{ row.errCount || 0 }}</span>
            </template>
          </el-table-column>
          <el-table-column label="延时" width="72" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column label="最新值 / 错误" min-width="240" class-name="mono">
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
    <el-tab-pane label="字节序转换与协议速查" name="tools">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">32位数值 ↔ 双寄存器互转工具</div>
          <el-form inline>
            <el-form-item label="类型">
              <el-select v-model="conv.type" style="width: 110px">
                <el-option value="float32" label="Float32" />
                <el-option value="uint32" label="Uint32" />
                <el-option value="int32" label="Int32" />
              </el-select>
            </el-form-item>
            <el-form-item label="字节序">
              <el-select v-model="conv.order" style="width: 200px">
                <el-option v-for="o in BYTE_ORDERS" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="数值">
              <el-input v-model="conv.value" style="width: 140px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="encodeConv">编码 → 寄存器</el-button>
            </el-form-item>
            <el-form-item label="Reg[0]">
              <el-input v-model="conv.r0" style="width: 100px" class="mono" />
            </el-form-item>
            <el-form-item label="Reg[1]">
              <el-input v-model="conv.r1" style="width: 100px" class="mono" />
            </el-form-item>
            <el-form-item>
              <el-button @click="decodeConv">解码 → 数值</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">Modbus-ASCII 协议速查 (Serial Line V1.02 §2.5.2)</div>
          <div class="hex-box" style="margin-bottom: 10px; font-size: 11.5px">
            ADU (≤513 字符) = ':' (0x3A) + HEX(SlaveAddr 1B + PDU ≤253B + LRC 1B) + CR LF (0x0D 0x0A)<br />
            默认串口: 9600 7E1 (偶校验, 10-bit; 无校验需 7N2) | LRC = 二进制累加和的二补码 uint8(-sum), 验证 sum+LRC == 0 | 字符间最大间隔: 1s | 示例: :010300000002FA&lt;CR&gt;&lt;LF&gt;
          </div>
          <el-table :data="[
            { fc: '0x01 / 0x02', name: '读线圈 / 离散输入', limit: 'Qty ∈ [1, 2000 (0x07D0)]', note: 'LSB 为起始地址，末字节高位补 0' },
            { fc: '0x03 / 0x04', name: '读保持 / 输入寄存器', limit: 'Qty ∈ [1, 125 (0x007D)]', note: '每寄存器 2 字节，高字节在前' },
            { fc: '0x05 / 0x06', name: '写单线圈 / 单寄存器', limit: '支持广播 0', note: '单播正常应答原样回显，广播不应答' },
            { fc: '0x07', name: '读异常状态 (串口)', limit: '无请求参数', note: '返回 1B 内部异常状态字节' },
            { fc: '0x08', name: '串口诊断 (串口)', limit: 'SubFunc=0x0000/0A~0F', note: '回环查询、清除与读取诊断计数器' },
            { fc: '0x0B', name: '获取通信事件计数', limit: '无请求参数', note: '返回 2B Status + 2B EventCount' },
            { fc: '0x0F / 0x10', name: '写多线圈 / 多寄存器', limit: '支持广播 0', note: '位 ≤1968，寄存器 ≤123' },
            { fc: '0x11', name: '报告从站 ID (串口)', limit: '无请求参数', note: '返回 ServerID + RunIndicator(0xFF) + 描述' },
            { fc: '0x16 / 0x17', name: '掩码写 / 读写多寄存器', limit: '0x17 读≤125 写≤121', note: '0x16 支持广播 0；0x17 先写后读' },
            { fc: '0x18', name: '读 FIFO 队列', limit: 'FIFOCount ≤ 31', note: '读取不清空；超 31 返回异常 0x03' },
            { fc: '0x2B / 0x0E', name: '读设备标识', limit: 'Code ∈ {01..04}', note: '超长时 MoreFollows=0xFF 分段' },
          ]" border size="small">
            <el-table-column prop="fc" label="功能码" width="110" class-name="mono" />
            <el-table-column prop="name" label="名称" width="160" />
            <el-table-column prop="limit" label="规范上限 / 取值" width="200" class-name="mono" />
            <el-table-column prop="note" label="说明" min-width="220" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
