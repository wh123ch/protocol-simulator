<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion, Refresh, Download, Upload } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import {
  FC_OPTIONS,
  BYTE_ORDERS,
  toInt16,
  toHex16,
  toBin16,
  parseRegInput,
  decodePair,
  encodeValueToRegs,
  deviceObjName,
} from '../utils/modbus'

const props = defineProps({
  running: Boolean,
})

const hexByte = (v) => ((Number(v) || 0) & 0xff).toString(16).toUpperCase().padStart(2, '0')
const hexWord = (v) => ((Number(v) || 0) & 0xffff).toString(16).toUpperCase().padStart(4, '0')

const tab = ref('manual')
const config = reactive({
  host: '127.0.0.1',
  port: 502,
  defaultUnitId: 1,
  connectTimeoutMs: 5000,
  responseTimeoutMs: 2000,
  retries: 1,
  maxInFlight: 4,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})
const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  lastError: '',
  totalSent: 0,
  totalOk: 0,
  totalExc: 0,
  totalErr: 0,
  discarded: 0,
})

// Manual request form
const reqMode = ref('structured') // 'structured' | 'raw'
const rawPduHex = ref('03 00 00 00 05')
const form = reactive({
  unitId: 1,
  fc: 0x03,
  address: 0,
  quantity: 5,
  singleBit: true,
  singleReg: '100',
  multiBits: '1, 0, 1, 1, 0',
  multiRegs: '100, 200, 300',
  andMask: '0x00F2',
  orMask: '0x0025',
  writeAddress: 0,
  readDevIdCode: 1,
  objectId: 0,
})

const lastResult = ref(null)
const sending = ref(false)
const byteOrder = ref('ABCD')
const polls = ref([])

// Converter state
const conv = reactive({
  type: 'float32',
  order: 'ABCD',
  value: '25.5',
  r0: '0x41CC',
  r1: '0x0000',
})

const fcGroup = computed(() => FC_OPTIONS.find((f) => f.code === form.fc)?.group || '')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) {
      Object.assign(config, snap.config)
      form.unitId = snap.config.defaultUnitId ?? 1
    }
    if (snap.status) Object.assign(status, snap.status)
    polls.value = snap.polls || []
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
    ElMessage.warning('请先点击右上角“启动连接”建立 TCP 连接')
    return
  }
  sending.value = true
  try {
    if (reqMode.value === 'raw') {
      lastResult.value = await invoke('send_raw', {
        unitId: form.unitId,
        pduHex: rawPduHex.value,
      })
    } else {
      const payload = {
        unitId: form.unitId,
        fc: form.fc,
        address: form.address,
        quantity: form.quantity,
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
        payload.writeAddress = form.writeAddress
        payload.regValues = parseRegList(form.multiRegs)
        if (!payload.regValues.length) throw new Error('请填写至少一个待写寄存器值')
      } else if (fcGroup.value === 'dev_id') {
        payload.readDevIdCode = form.readDevIdCode
        payload.objectId = form.objectId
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

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

// Polling management
function addPollTask() {
  polls.value.push({
    id: `poll-${Date.now()}`,
    name: `任务${polls.value.length + 1}`,
    enabled: false,
    unitId: config.defaultUnitId,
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
      unitId: Number(t.unitId),
      fc: Number(t.fc),
      address: Number(t.address),
      quantity: Number(t.quantity),
      intervalMs: Number(t.intervalMs),
    }))
    polls.value = await invoke('set_poll_tasks', clean)
    ElMessage.success('轮询任务已保存并生效')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function togglePoll(row) {
  await invoke('toggle_poll_task', { id: row.id, enabled: row.enabled })
}

async function setAllPolls(enabled) {
  polls.value.forEach((t) => { t.enabled = enabled })
  await savePolls()
}

function previewPollValues(row) {
  if (row.lastRegs?.length) return row.lastRegs.join(', ')
  if (row.lastBits?.length) return row.lastBits.map((b) => (b ? '1' : '0')).join(' ')
  return '-'
}

async function exportPolls() {
  const clean = polls.value.map(({ id, name, enabled, unitId, fc, address, quantity, intervalMs }) => ({
    id, name, enabled, unitId, fc, address, quantity, intervalMs,
  }))
  const saved = await saveTextFile('modbus-poll-tasks.json', JSON.stringify(clean, null, 2))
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

// Converter functions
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
  unsubs.push(onEvent('modbus:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('modbus:polls', (list) => { if (list) polls.value = list }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Manual Request -->
    <el-tab-pane label="连接与手动调试" name="manual">
      <div style="overflow: auto; padding-right: 4px">
        <!-- Connection Bar -->
        <div class="section-card" style="padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">服务端IP</span>
              <el-input v-model="config.host" :disabled="running" style="width: 130px" class="mono" />
              <span class="muted">端口</span>
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
              <span class="muted">默认UID</span>
              <el-input-number v-model="config.defaultUnitId" :min="0" :max="255" :disabled="running" controls-position="right" style="width: 72px" />
              <span class="muted">超时(ms)</span>
              <el-input-number v-model="config.responseTimeoutMs" :min="100" :max="60000" :step="200" :disabled="running" controls-position="right" style="width: 90px" />
              <span class="muted">重试</span>
              <el-input-number v-model="config.retries" :min="0" :max="10" :disabled="running" controls-position="right" style="width: 66px" />
              <span class="muted">并发</span>
              <el-input-number v-model="config.maxInFlight" :min="1" :max="16" :disabled="running" controls-position="right" style="width: 66px" />
              <el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" />
            </div>
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size: 11px; color: var(--err)">
                {{ status.lastError }}
              </span>
              <span v-if="status.localAddr" class="muted mono">{{ status.localAddr }} → {{ status.remoteAddr }}</span>
              <span class="muted mono">发送: <strong>{{ status.totalSent }}</strong></span>
              <span class="muted mono">正常: <strong style="color: var(--ok)">{{ status.totalOk }}</strong></span>
              <span class="muted mono">异常应答: <strong style="color: var(--warn)">{{ status.totalExc }}</strong></span>
              <span class="muted mono">错误/超时: <strong style="color: var(--err)">{{ status.totalErr }}</strong></span>
              <span class="muted mono">无主丢弃: <strong>{{ status.discarded }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
              <el-button @click="onClearStats">清零统计</el-button>
            </div>
          </div>
        </div>

        <!-- Request Builder -->
        <div class="section-card">
          <div class="section-title">
            <span>构造请求</span>
            <el-radio-group v-model="reqMode" size="small">
              <el-radio-button value="structured">标准功能码 (12种)</el-radio-button>
              <el-radio-button value="raw">自定义 PDU (Hex)</el-radio-button>
            </el-radio-group>
          </div>

          <template v-if="reqMode === 'structured'">
            <el-form inline label-width="76px">
              <el-form-item label="Unit ID">
                <el-input-number v-model="form.unitId" :min="0" :max="255" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item label="功能码">
                <el-select v-model="form.fc" style="width: 260px">
                  <el-option v-for="fc in FC_OPTIONS" :key="fc.code" :value="fc.code" :label="fc.label" />
                </el-select>
              </el-form-item>

              <el-form-item v-if="fcGroup !== 'dev_id'" :label="fcGroup === 'rw_multi_reg' ? '读地址' : fcGroup === 'fifo' ? '指针地址' : '起始地址'">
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
              <el-form-item label="Unit ID">
                <el-input-number v-model="form.unitId" :min="0" :max="255" controls-position="right" style="width: 82px" />
              </el-form-item>
              <el-form-item label="原始 PDU (不含 MBAP 头)">
                <el-input v-model="rawPduHex" placeholder="例如 03 00 00 00 05 或 07 (测试仅串口功能码)" style="width: 420px" class="mono" />
              </el-form-item>
            </el-form>
          </template>

          <div style="margin-top: 8px; display: flex; align-items: center; gap: 10px">
            <el-button type="primary" :icon="Promotion" :loading="sending" @click="onSend">发送请求</el-button>
            <span class="muted">地址采用 0 起始的 PDU 地址（编号 X 对应 PDU 地址 X-1）；TCP 异常应答 (FC+0x80) 按规范属于肯定确认。</span>
          </div>
        </div>

        <!-- Response Result -->
        <div v-if="lastResult" class="section-card">
          <div class="section-title">
            <div class="toolbar-group">
              <span>最近一次应答</span>
              <el-tag :type="lastResult.response.isException ? 'warning' : 'success'" effect="dark">
                {{ lastResult.response.isException ? `异常应答 0x${hexByte(lastResult.response.exceptionCode)}` : '正常应答' }}
              </el-tag>
              <span class="muted mono">TID=0x{{ hexWord(lastResult.txId) }}</span>
              <span class="muted mono">UID={{ lastResult.unitId }}</span>
              <span class="muted mono">耗时={{ (lastResult.latencyMs ?? 0).toFixed(2) }}ms</span>
              <span class="muted mono">尝试={{ lastResult.attempts }}</span>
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

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
            <div><div class="muted" style="margin-bottom: 3px">TX ADU:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
            <div><div class="muted" style="margin-bottom: 3px">RX ADU:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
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
            <template #default="{ row }"><el-switch v-model="row.enabled" @change="togglePoll(row)" /></template>
          </el-table-column>
          <el-table-column label="任务名称" width="135">
            <template #default="{ row }"><el-input v-model="row.name" /></template>
          </el-table-column>
          <el-table-column label="UID" width="70">
            <template #default="{ row }"><el-input-number v-model="row.unitId" :min="0" :max="255" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="功能码" width="135">
            <template #default="{ row }">
              <el-select v-model="row.fc" style="width: 100%">
                <el-option :value="1" label="0x01 读线圈" />
                <el-option :value="2" label="0x02 读离散输入" />
                <el-option :value="3" label="0x03 读保持寄存器" />
                <el-option :value="4" label="0x04 读输入寄存器" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="地址" width="84">
            <template #default="{ row }"><el-input-number v-model="row.address" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template>
          </el-table-column>
          <el-table-column label="数量" width="78">
            <template #default="{ row }"><el-input-number v-model="row.quantity" :min="1" :max="row.fc <= 2 ? 2000 : 125" controls-position="right" style="width: 100%" /></template>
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
          <div class="section-title">Modbus-TCP 协议速查 (V1.1b3 / V1.0b)</div>
          <div class="hex-box" style="margin-bottom: 10px; font-size: 11.5px">
            ADU (≤260B) = MBAP Header (7B) + PDU (≤253B) | 全部大端序 | 默认端口 TCP 502 | 无 CRC<br />
            MBAP = TransactionID(2B) | ProtocolID(2B=0x0000) | Length(2B=UnitID+PDU) | UnitID(1B, 直连推荐 0xFF)
          </div>
          <el-table :data="[
            { fc: '0x01 / 0x02', name: '读线圈 / 离散输入', limit: 'Qty ∈ [1, 2000 (0x07D0)]', note: 'LSB 为起始地址，末字节高位补 0' },
            { fc: '0x03 / 0x04', name: '读保持 / 输入寄存器', limit: 'Qty ∈ [1, 125 (0x007D)]', note: '每寄存器 2 字节，高字节在前' },
            { fc: '0x05', name: '写单个线圈', limit: 'Value ∈ {0x0000, 0xFF00}', note: '其它值返回异常 0x03' },
            { fc: '0x06', name: '写单个寄存器', limit: 'Value ∈ [0x0000, 0xFFFF]', note: '正常应答原样回显' },
            { fc: '0x0F', name: '写多个线圈', limit: 'Qty ∈ [1, 1968 (0x07B0)]', note: 'ByteCount = ⌈Qty / 8⌉' },
            { fc: '0x10', name: '写多个寄存器', limit: 'Qty ∈ [1, 123 (0x007B)]', note: 'ByteCount = 2 × Qty' },
            { fc: '0x16', name: '掩码写寄存器', limit: 'AndMask, OrMask (16位)', note: '(Cur & AND) | (OR & ~AND)' },
            { fc: '0x17', name: '读写多个寄存器', limit: '读[1,125], 写[1,121]', note: '先执行写，再执行读' },
            { fc: '0x18', name: '读 FIFO 队列', limit: 'FIFOCount ≤ 31', note: '读取不清空；超 31 返回异常 0x03' },
            { fc: '0x2B / 0x0E', name: '读设备标识', limit: 'Code ∈ {01..04}', note: '超 253B 时 MoreFollows=0xFF 分段' },
          ]" border size="small">
            <el-table-column prop="fc" label="功能码" width="110" class-name="mono" />
            <el-table-column prop="name" label="名称" width="150" />
            <el-table-column prop="limit" label="规范上限 / 取值" width="210" class-name="mono" />
            <el-table-column prop="note" label="说明" min-width="200" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
