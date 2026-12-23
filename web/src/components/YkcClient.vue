<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 8768, transport: 'tcp', pileNo: '32010200000001', gunNo: 1, autoReconnect: true, reconnectIntervalMs: 3000, timeoutMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false, peer: '' })
const rt = reactive({ status: 3, voltage: 400.5, current: 62.5, soc: 78, energy: 18.4321 })
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))
function buildConfigPayload() { return { ...config, port: Number(config.port) || 8768, gunNo: Number(config.gunNo) || 1, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(showErr = false) {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
  } catch (e) {
    if (showErr) ElMessage.error(formatError(e))
  }
}
async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    if (lastResult.value?.noAckExpected) {
      ElMessage.info('0x13 实时监测已单向上送（协议无需平台应答）')
    } else {
      ElMessage.success(lastResult.value?.summary || '成功')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || '重连失败')
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(true); unsubs.push(onEvent('ykc:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">平台IP</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">桩编码(14位BCD)</span><el-input v-model="config.pileNo" :disabled="running" style="width: 155px" class="mono" />
        <span class="muted">枪号</span><el-input-number v-model="config.gunNo" :min="1" :max="8" :disabled="running" controls-position="right" style="width: 68px" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">自动重连</el-checkbox>
        <span class="muted">重连间隔(ms)</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">充电桩上行指令 (YKC V1.5/V1.6, CRC16-Modbus LE)</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 10px">
        <el-button type="primary" @click="call('login')">0x01 登录认证</el-button>
        <el-button @click="call('heartbeat')">0x03 心跳</el-button>
        <el-button @click="call('billing_check')">0x05 计费验证</el-button>
        <el-button @click="call('billing_req')">0x09 计费请求</el-button>
        <el-button type="warning" @click="call('report_trade')">0x3B 交易记录上报</el-button>
      </div>
      <el-form inline label-width="64px">
        <el-form-item label="状态">
          <el-select v-model="rt.status" style="width: 96px">
            <el-option :value="0" label="0 离线" />
            <el-option :value="1" label="1 故障" />
            <el-option :value="2" label="2 空闲" />
            <el-option :value="3" label="3 充电中" />
          </el-select>
        </el-form-item>
        <el-form-item label="电压"><el-input-number v-model="rt.voltage" :step="1" style="width: 95px" /></el-form-item>
        <el-form-item label="电流"><el-input-number v-model="rt.current" :step="1" style="width: 95px" /></el-form-item>
        <el-form-item label="SOC"><el-input-number v-model="rt.soc" :min="0" :max="100" style="width: 80px" /></el-form-item>
        <el-form-item label="电量"><el-input-number v-model="rt.energy" :precision="4" :step="0.5" style="width: 115px" /></el-form-item>
        <el-form-item><el-button type="primary" :icon="Promotion" @click="call('report_realtime', rt)">0x13 实时监测上报</el-button></el-form-item>
      </el-form>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">应答：{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || (lastResult.noAckExpected ? '（单向上送，协议无需应答）' : '') }}</div></div>
      </div>
    </div>
  </div>
</template>
