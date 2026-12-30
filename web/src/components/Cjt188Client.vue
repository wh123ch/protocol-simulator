<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterType: 0x10, meterAddr: '00000000000001' })
const status = reactive({ state: 'stopped', connected: false, portName: '', lastError: '' })
const offsetVal = ref('00020000')
const lastResult = ref(null)
function buildConfigPayload() { return { ...config, baudRate: Number(config.baudRate) || 2400, dataBits: Number(config.dataBits) || 8, meterType: Number(config.meterType) || 0x10 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { try { const s = await invoke('get_snapshot'); if (s?.config) Object.assign(config, s.config); if (s?.status) Object.assign(status, s.status) } catch (e) { ElMessage.error(formatError(e)) } }
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    if (lastResult.value?.isException) {
      ElMessage.warning(lastResult.value?.summary || tr('仪表返回异常应答', 'Meter returned exception reply'))
    } else {
      ElMessage.success(lastResult.value?.summary || tr('成功', 'Success'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('cjt188:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 8px; flex-wrap: wrap">
        <span class="muted">{{ tr('仪表类型', 'Meter Type') }}</span>
        <el-select v-model="config.meterType" style="width: 225px">
          <el-option :value="0x10" :label="tr('0x10 冷水水表', '0x10 Cold Water Meter')" />
          <el-option :value="0x11" :label="tr('0x11 热水水表', '0x11 Hot Water Meter')" />
          <el-option :value="0x12" :label="tr('0x12 直饮水水表', '0x12 Drinking Water Meter')" />
          <el-option :value="0x13" :label="tr('0x13 中水水表', '0x13 Reclaimed Water Meter')" />
          <el-option :value="0x20" :label="tr('0x20 热量表(计热量)', '0x20 Heat Meter (Heating)')" />
          <el-option :value="0x21" :label="tr('0x21 热量表(计冷量)', '0x21 Heat Meter (Cooling)')" />
          <el-option :value="0x30" :label="tr('0x30 燃气表', '0x30 Gas Meter')" />
          <el-option :value="0x40" :label="tr('0x40 电度表', '0x40 Electricity Meter')" />
        </el-select>
        <span class="muted">{{ tr('表号(14位BCD)', 'Address (14-digit BCD)') }}</span><el-input v-model="config.meterAddr" class="mono" style="width: 165px" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? tr(`串口已打开 ${status.portName}`, `Serial Open ${status.portName}`) : tr('未打开串口', 'Serial Closed') }}</span>
        <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('CJ/T 188 仪表指令（纯串口，自动 FE 前导符与 CS 校验）', 'CJ/T 188 Meter Commands (Serial only, auto FE preamble & CS checksum)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 8px">
        <el-button type="primary" @click="call('read_data')">{{ tr('0x01 读当前累积流量 (901F)', '0x01 Read Total Flow (901F)') }}</el-button>
        <el-button @click="call('read_addr')">{{ tr('0x03 广播读表地址 (AA..AA)', '0x03 Broadcast Read Addr (AA..AA)') }}</el-button>
        <el-button type="success" @click="call('valve_ctrl', { open: true })">{{ tr('0x04 开阀 (0x55)', '0x04 Open Valve (0x55)') }}</el-button>
        <el-button type="danger" @click="call('valve_ctrl', { open: false })">{{ tr('0x04 关阀 (0x99)', '0x04 Close Valve (0x99)') }}</el-button>
      </div>
      <div class="toolbar-group">
        <span class="muted">{{ tr('置表底数(BCD)', 'Base Value (BCD)') }}</span><el-input v-model="offsetVal" class="mono" style="width: 130px" />
        <el-button type="warning" @click="call('write_offset', { flowValue: offsetVal })">{{ tr('0x16 写机电同步数', '0x16 Write Meter Offset') }}</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }} <span v-if="lastResult.value" class="mono" style="color: var(--ok)">{{ tr('值=', 'Value=') }}{{ lastResult.value }}</span></div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
