<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('manual')
const reqMode = ref('structured')

const config = reactive({
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  transport: 'serial',
  defaultSlaveAddr: 1,
  retries: 1,
})

const status = reactive({
  state: 'stopped',
  portName: '',
  lineSpec: '9600 8E1',
  lastError: '',
  totalSent: 0,
  totalOk: 0,
  totalExc: 0,
  totalErr: 0,
})

const fcOptions = [
  { code: 0x01, label: '0x01 读线圈', group: 'read' },
  { code: 0x02, label: '0x02 读离散输入', group: 'read' },
  { code: 0x03, label: '0x03 读保持寄存器', group: 'read' },
  { code: 0x04, label: '0x04 读输入寄存器', group: 'read' },
  { code: 0x05, label: '0x05 写单个线圈', group: 'write_bit' },
  { code: 0x06, label: '0x06 写单个寄存器', group: 'write_reg' },
  { code: 0x07, label: '0x07 读异常状态 (串口)', group: 'none' },
  { code: 0x08, label: '0x08 串口诊断 (串口)', group: 'diag' },
  { code: 0x0B, label: '0x0B 获取事件计数 (串口)', group: 'none' },
  { code: 0x0F, label: '0x0F 写多个线圈', group: 'write_bits' },
  { code: 0x10, label: '0x10 写多个寄存器', group: 'write_regs' },
  { code: 0x11, label: '0x11 报告从站ID (串口)', group: 'none' },
  { code: 0x16, label: '0x16 掩码写寄存器', group: 'mask' },
  { code: 0x17, label: '0x17 读写多个寄存器', group: 'rw_regs' },
  { code: 0x18, label: '0x18 读 FIFO 队列', group: 'fifo' },
  { code: 0x2B, label: '0x2B/0x0E 读设备标识', group: 'devid' },
]

const diagSubs = [
  { value: 0x0000, label: '0x0000 回环查询数据' },
  { value: 0x000A, label: '0x000A 清除计数器' },
  { value: 0x000B, label: '0x000B 总线消息计数' },
  { value: 0x000C, label: '0x000C 通信错误计数' },
  { value: 0x000D, label: '0x000D 异常响应计数' },
  { value: 0x000E, label: '0x000E 从站消息计数' },
  { value: 0x000F, label: '0x000F 无应答计数' },
]

const form = reactive({
  slaveAddr: 1,
  fc: 0x03,
  address: 0,
  quantity: 4,
  singleBit: true,
  singleReg: 100,
  multiBits: '1,0,1,1',
  multiRegs: '100,200,300',
  andMask: '0x00F2',
  orMask: '0x0025',
  writeAddress: 0,
  subFunc: 0x0000,
  diagData: '0x1234',
  readDevIdCode: 1,
  objectId: 0,
})

const rawHex = ref('03 00 00 00 02')
const appendCrc = ref(true)
const result = ref(null)
const polls = ref([])

const fcGroup = computed(() => fcOptions.find((f) => f.code === form.fc)?.group || 'none')

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    timeoutMs: Number(config.timeoutMs) || 1000,
    frameGapMs: Number(config.frameGapMs) || 0,
    defaultSlaveAddr: Number(config.defaultSlaveAddr) || 1,
    retries: Number(config.retries) || 0,
  }
}
defineExpose({ buildConfigPayload })

function parseNumList(txt) {
  return String(txt || '').split(/[\s,;，；]+/).filter(Boolean).map((s) => Number(s) & 0xffff)
}
function parseBitList(txt) {
  return String(txt || '').split(/[\s,;，；]+/).filter(Boolean).map((s) => ['1', 'true', 'on'].includes(s.toLowerCase()))
}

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
    ElMessage.error(formatError(e))
  }
}

async function onSend() {
  if (status.state !== 'connected') {
    ElMessage.warning('请先点击右上角「启动连接」打开串口')
    return
  }
  try {
    if (reqMode.value === 'raw') {
      result.value = await invoke('send_raw', {
        slaveAddr: Number(form.slaveAddr),
        hex: rawHex.value,
        appendCrc: appendCrc.value,
      })
      return
    }
    result.value = await invoke('send_request', {
      slaveAddr: Number(form.slaveAddr),
      fc: Number(form.fc),
      address: Number(form.address) || 0,
      quantity: Number(form.quantity) || 1,
      singleBit: !!form.singleBit,
      singleReg: Number(form.singleReg) & 0xffff,
      multiBits: parseBitList(form.multiBits),
      multiRegs: parseNumList(form.multiRegs),
      andMask: Number(form.andMask) & 0xffff,
      orMask: Number(form.orMask) & 0xffff,
      writeAddress: Number(form.writeAddress) || 0,
      subFunc: Number(form.subFunc) || 0,
      diagData: Number(form.diagData) & 0xffff,
      readDevIdCode: Number(form.readDevIdCode) || 1,
      objectId: Number(form.objectId) || 0,
    })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addPoll() {
  polls.value.push({
    id: `rtu-${Date.now()}`,
    enabled: true,
    name: `从站${form.slaveAddr} FC03`,
    intervalMs: 1000,
    request: { slaveAddr: Number(form.slaveAddr) || 1, fc: 3, address: 0, quantity: 4 },
    lastValue: '',
    lastError: '',
    updatedAt: '',
  })
}
async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success('已应用轮询任务')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('modbusrtu:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('modbusrtu:polls', (l) => { if (Array.isArray(l)) polls.value = l }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin: 8px 12px 6px; padding: 8px 12px">
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap">
        <SerialConfigBar
          v-model="config"
          :disabled="running"
          :transport="config.transport"
          show-timeout
          show-frame-gap
          @update:transport="(v) => (config.transport = v)"
        />
        <span class="status-pill" :class="{ running: status.state === 'connected' }">
          <span class="dot"></span>{{ status.state === 'connected' ? `串口已打开 ${status.portName}` : '未打开串口' }}
        </span>
      </div>
      <div class="toolbar-group" style="margin-top: 6px">
        <span class="muted">默认从站</span>
        <el-input-number v-model="config.defaultSlaveAddr" :disabled="running" :min="0" :max="247" size="small" style="width: 78px" controls-position="right" />
        <span class="muted">重试次数</span>
        <el-input-number v-model="config.retries" :disabled="running" :min="0" :max="5" size="small" style="width: 70px" controls-position="right" />
        <span class="muted mono" style="margin-left: 12px; font-size: 12px">
          发送={{ status.totalSent }} 成功={{ status.totalOk }} 异常={{ status.totalExc }} 错误={{ status.totalErr }}
        </span>
      </div>
      <div v-if="status.lastError && running" style="margin-top: 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="手动请求发送" name="manual">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-radio-group v-model="reqMode" size="small">
              <el-radio-button value="structured">结构化请求</el-radio-button>
              <el-radio-button value="raw">原始 HEX</el-radio-button>
            </el-radio-group>
            <span class="muted">从站地址 (0=广播)</span>
            <el-input-number v-model="form.slaveAddr" :min="0" :max="247" size="small" style="width: 82px" controls-position="right" />
            <el-button size="small" type="primary" :icon="Promotion" @click="onSend">发送</el-button>
          </div>

          <template v-if="reqMode === 'structured'">
            <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
              <span class="muted">功能码</span>
              <el-select v-model="form.fc" size="small" style="width: 220px">
                <el-option v-for="o in fcOptions" :key="o.code" :value="o.code" :label="o.label" />
              </el-select>

              <template v-if="fcGroup === 'read' || fcGroup === 'rw_regs'">
                <span class="muted">起始地址</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <span class="muted">数量</span>
                <el-input-number v-model="form.quantity" :min="1" :max="125" size="small" style="width: 78px" controls-position="right" />
              </template>
              <template v-if="fcGroup === 'write_bit'">
                <span class="muted">地址</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <el-switch v-model="form.singleBit" active-text="ON" inactive-text="OFF" />
              </template>
              <template v-if="fcGroup === 'write_reg'">
                <span class="muted">地址</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <span class="muted">值</span>
                <el-input-number v-model="form.singleReg" :min="0" :max="65535" size="small" style="width: 96px" controls-position="right" />
              </template>
              <template v-if="fcGroup === 'write_bits'">
                <span class="muted">起始</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <el-input v-model="form.multiBits" size="small" style="width: 180px" class="mono" placeholder="1,0,1,1" />
              </template>
              <template v-if="fcGroup === 'write_regs' || fcGroup === 'rw_regs'">
                <span v-if="fcGroup === 'rw_regs'" class="muted">写起始</span>
                <span v-else class="muted">起始</span>
                <el-input-number v-if="fcGroup === 'rw_regs'" v-model="form.writeAddress" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <el-input-number v-else v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <el-input v-model="form.multiRegs" size="small" style="width: 200px" class="mono" placeholder="100,200,300" />
              </template>
              <template v-if="fcGroup === 'mask'">
                <span class="muted">地址</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 86px" controls-position="right" />
                <span class="muted">AND</span><el-input v-model="form.andMask" size="small" style="width: 86px" class="mono" />
                <span class="muted">OR</span><el-input v-model="form.orMask" size="small" style="width: 86px" class="mono" />
              </template>
              <template v-if="fcGroup === 'diag'">
                <el-select v-model="form.subFunc" size="small" style="width: 185px">
                  <el-option v-for="d in diagSubs" :key="d.value" :value="d.value" :label="d.label" />
                </el-select>
                <span class="muted">数据</span><el-input v-model="form.diagData" size="small" style="width: 88px" class="mono" />
              </template>
              <template v-if="fcGroup === 'fifo'">
                <span class="muted">FIFO 指针地址</span>
                <el-input-number v-model="form.address" :min="0" :max="65535" size="small" style="width: 96px" controls-position="right" />
              </template>
              <template v-if="fcGroup === 'devid'">
                <span class="muted">级别</span>
                <el-input-number v-model="form.readDevIdCode" :min="1" :max="4" size="small" style="width: 68px" controls-position="right" />
                <span class="muted">对象ID</span>
                <el-input-number v-model="form.objectId" :min="0" :max="255" size="small" style="width: 78px" controls-position="right" />
              </template>
            </div>
          </template>

          <template v-else>
            <div class="toolbar-group">
              <el-input v-model="rawHex" size="small" style="width: 340px" class="mono" placeholder="输入 PDU 或完整 RTU 帧 HEX" />
              <el-checkbox v-model="appendCrc" size="small">自动封装从站地址与 CRC16</el-checkbox>
            </div>
          </template>

          <pre v-if="result" class="hex-box" style="margin-top: 8px; white-space: pre-wrap; max-height: 260px; overflow: auto">{{ JSON.stringify(result, null, 2) }}</pre>
        </div>
      </el-tab-pane>

      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar">
          <span class="muted">串口周期轮询任务（串行队列执行）</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">新增</el-button>
            <el-button size="small" type="primary" @click="savePolls">应用</el-button>
          </div>
        </div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="从站" width="75"><template #default="{ row }"><el-input-number v-model="row.request.slaveAddr" :min="1" :max="247" size="small" controls-position="right" style="width: 64px" /></template></el-table-column>
          <el-table-column label="FC" width="75"><template #default="{ row }"><el-input-number v-model="row.request.fc" :min="1" :max="43" size="small" controls-position="right" style="width: 64px" /></template></el-table-column>
          <el-table-column label="地址" width="85"><template #default="{ row }"><el-input-number v-model="row.request.address" :min="0" :max="65535" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
          <el-table-column label="数量" width="75"><template #default="{ row }"><el-input-number v-model="row.request.quantity" :min="1" :max="125" size="small" controls-position="right" style="width: 64px" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="95"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 82px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="220">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all" class="mono">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ row.lastValue || '-' }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="updatedAt" label="更新时间" width="100" class-name="mono" />
          <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
