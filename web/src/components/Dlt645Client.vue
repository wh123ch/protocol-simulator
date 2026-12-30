<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterAddr: '000000000001' })
const status = reactive({ state: 'stopped', connected: false, portName: '', lastError: '' })
const di = ref('00010000')
const writeVal = ref('00023456')
const lastResult = ref(null)
const diChoices = computed(() => [
  { v: '00000000', l: tr('00000000 组合有功总电能', '00000000 Combined Active Energy') },
  { v: '00010000', l: tr('00010000 正向有功总电能', '00010000 Forward Active Energy') },
  { v: '00020000', l: tr('00020000 反向有功总电能', '00020000 Reverse Active Energy') },
  { v: '02010100', l: tr('02010100 A相电压', '02010100 Phase A Voltage') },
  { v: '02020100', l: tr('02020100 A相电流', '02020100 Phase A Current') },
  { v: '02030000', l: tr('02030000 瞬时总有功功率', '02030000 Instant Active Power') },
  { v: '04000101', l: tr('04000101 日期及星期', '04000101 Date & Weekday') },
  { v: '04000102', l: tr('04000102 时间', '04000102 Time') },
])
function buildConfigPayload() { return { ...config, baudRate: Number(config.baudRate) || 2400, dataBits: Number(config.dataBits) || 8 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { try { const s = await invoke('get_snapshot'); if (s?.config) Object.assign(config, s.config); if (s?.status) Object.assign(status, s.status) } catch (e) { ElMessage.error(formatError(e)) } }
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    if (lastResult.value?.isException) {
      ElMessage.warning(lastResult.value?.summary || tr(`电表返回异常 ${lastResult.value?.errCode || ''}`, `Meter returned exception ${lastResult.value?.errCode || ''}`))
    } else {
      ElMessage.success(lastResult.value?.summary || tr('成功', 'Success'))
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
        <span class="muted">{{ tr('电表地址(12位BCD)', 'Meter Addr (12-digit BCD)') }}</span><el-input v-model="config.meterAddr" class="mono" style="width: 145px" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? tr(`串口已打开 ${status.portName}`, `Serial open ${status.portName}`) : tr('未打开串口', 'Serial closed') }}</span>
        <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('DL/T 645-2007 读/写指令（纯串口，自动加减 33H 与 FE 前导符）', 'DL/T 645-2007 Read/Write (Serial only, auto ±33H & FE preamble)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 8px">
        <span class="muted">{{ tr('数据标识 DI', 'Data ID (DI)') }}</span>
        <el-select v-model="di" filterable allow-create style="width: 265px"><el-option v-for="o in diChoices" :key="o.v" :value="o.v" :label="o.l" /></el-select>
        <el-button type="primary" :icon="Promotion" @click="call('read_data', { addr: config.meterAddr, di })">{{ tr('0x11 读数据', '0x11 Read Data') }}</el-button>
        <el-input v-model="writeVal" class="mono" style="width: 120px" :placeholder="tr('BCD值', 'BCD value')" />
        <el-button type="warning" @click="call('write_data', { addr: config.meterAddr, di, value: writeVal })">{{ tr('0x14 写数据', '0x14 Write Data') }}</el-button>
      </div>
      <div class="toolbar-group">
        <el-button @click="call('read_addr')">{{ tr('0x13 广播读表号 (AA..AA)', '0x13 Broadcast Read Addr (AA..AA)') }}</el-button>
        <el-button @click="call('broadcast_time')">{{ tr('0x08 广播校时 (99..99)', '0x08 Broadcast Time Sync (99..99)') }}</el-button>
        <el-button @click="call('freeze')">{{ tr('0x16 冻结', '0x16 Freeze') }}</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }} <span v-if="lastResult.value" class="mono" style="color: var(--ok)">{{ tr('解析值=', 'Parsed=') }}{{ lastResult.value }}</span></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || tr('(广播无应答)', '(No reply for broadcast)') }}</div></div>
      </div>
    </div>
  </div>
</template>
