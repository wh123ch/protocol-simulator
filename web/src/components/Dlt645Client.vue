<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterAddr: '000000000001' })
const status = reactive({ state: 'stopped', connected: false, portName: '', lastError: '' })
const di = ref('00010000')
const writeVal = ref('00023456')
const lastResult = ref(null)
const diChoices = [
  { v: '00000000', l: '00000000 组合有功总电能' },
  { v: '00010000', l: '00010000 正向有功总电能' },
  { v: '00020000', l: '00020000 反向有功总电能' },
  { v: '02010100', l: '02010100 A相电压' },
  { v: '02020100', l: '02020100 A相电流' },
  { v: '02030000', l: '02030000 瞬时总有功功率' },
  { v: '04000101', l: '04000101 日期及星期' },
  { v: '04000102', l: '04000102 时间' },
]
function buildConfigPayload() { return { ...config, baudRate: Number(config.baudRate) || 2400, dataBits: Number(config.dataBits) || 8 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { try { const s = await invoke('get_snapshot'); if (s?.config) Object.assign(config, s.config); if (s?.status) Object.assign(status, s.status) } catch (e) { ElMessage.error(formatError(e)) } }
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    if (lastResult.value?.isException) {
      ElMessage.warning(lastResult.value?.summary || `电表返回异常 ${lastResult.value?.errCode || ''}`)
    } else {
      ElMessage.success(lastResult.value?.summary || '成功')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('dlt645:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 8px">
        <span class="muted">电表地址(12位BCD)</span><el-input v-model="config.meterAddr" class="mono" style="width: 145px" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? `串口已打开 ${status.portName}` : '未打开串口' }}</span>
        <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">DL/T 645-2007 读/写指令（纯串口，自动加减 33H 与 FE 前导符）</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 8px">
        <span class="muted">数据标识 DI</span>
        <el-select v-model="di" filterable allow-create style="width: 225px"><el-option v-for="o in diChoices" :key="o.v" :value="o.v" :label="o.l" /></el-select>
        <el-button type="primary" :icon="Promotion" @click="call('read_data', { addr: config.meterAddr, di })">0x11 读数据</el-button>
        <el-input v-model="writeVal" class="mono" style="width: 120px" placeholder="BCD值" />
        <el-button type="warning" @click="call('write_data', { addr: config.meterAddr, di, value: writeVal })">0x14 写数据</el-button>
      </div>
      <div class="toolbar-group">
        <el-button @click="call('read_addr')">0x13 广播读表号 (AA..AA)</el-button>
        <el-button @click="call('broadcast_time')">0x08 广播校时 (99..99)</el-button>
        <el-button @click="call('freeze')">0x16 冻结</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">应答：{{ lastResult.summary }} <span v-if="lastResult.value" class="mono" style="color: var(--ok)">解析值={{ lastResult.value }}</span></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || '(广播无应答)' }}</div></div>
      </div>
    </div>
  </div>
</template>
