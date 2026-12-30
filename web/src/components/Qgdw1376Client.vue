<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ mode: 'tcp', host: '127.0.0.1', port: 9001, transport: 'tcp', portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, region: '1101', termId: 1, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ state: 'stopped', lastError: '', connected: false })
const afn = ref(0x0c)
const payloadHex = ref('')
const lastResult = ref(null)
const statusLabel = computed(() => ({ connected: config.mode === 'serial' ? tr('串口已打开', 'Serial Open') : tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))
const afnOptions = computed(() => [
  { value: 0x00, label: tr('AFN=0x00 确认/否认', 'AFN=0x00 Confirm / Deny') },
  { value: 0x01, label: tr('AFN=0x01 复位', 'AFN=0x01 Reset') },
  { value: 0x02, label: tr('AFN=0x02 链路检测', 'AFN=0x02 Link Check') },
  { value: 0x04, label: tr('AFN=0x04 设置参数(F1)', 'AFN=0x04 Set Params (F1)') },
  { value: 0x0a, label: tr('AFN=0x0A 查询参数(F1)', 'AFN=0x0A Query Params (F1)') },
  { value: 0x0c, label: tr('AFN=0x0C 召测1类实时数据(F25)', 'AFN=0x0C Read Class 1 Real-Time (F25)') },
  { value: 0x0d, label: tr('AFN=0x0D 召测2类历史数据', 'AFN=0x0D Read Class 2 History') },
  { value: 0x0e, label: tr('AFN=0x0E 召测3类事件', 'AFN=0x0E Read Class 3 Events') },
  { value: 0x10, label: tr('AFN=0x10 透明转发', 'AFN=0x10 Transparent Forward') },
])
function buildConfigPayload() { return { ...config, port: Number(config.port) || 9001, termId: Number(config.termId) || 1, timeoutMs: Number(config.timeoutMs) || 1500, baudRate: Number(config.baudRate) || 9600, dataBits: Number(config.dataBits) || 8, reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendAfn(code) {
  try {
    lastResult.value = await invoke('send_afn', { afn: code, payloadHex: payloadHex.value.trim() })
    ElMessage.success(lastResult.value?.summary || tr('成功', 'Success'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res && res.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
const unsubs = []
onMounted(async () => { await loadSnapshot(); unsubs.push(onEvent('qgdw1376:client_status', (st) => { if (st) Object.assign(status, st) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="overflow: auto; padding: 0 4px">
    <div class="section-card">
      <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
        <span class="muted">{{ tr('通信方式', 'Mode') }}</span>
        <el-radio-group v-model="config.mode" :disabled="running" size="small"><el-radio-button value="tcp">TCP</el-radio-button><el-radio-button value="serial">{{ tr('串口', 'Serial') }}</el-radio-button></el-radio-group>
        <span class="muted">{{ tr('行政区划', 'Region') }}</span><el-input v-model="config.region" :disabled="running" class="mono" style="width: 82px" />
        <span class="muted">{{ tr('终端地址', 'Term Addr') }}</span><el-input-number v-model="config.termId" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" />
      </div>
      <div v-if="config.mode === 'tcp'" class="toolbar-group" style="flex-wrap: wrap">
        <span class="muted">{{ tr('终端IP', 'Term IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 125px" class="mono" />
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('超时(ms)', 'Timeout(ms)') }}</span><el-input-number v-model="config.timeoutMs" :min="200" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" />
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连间隔(ms)', 'Retry(ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" />
        <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <SerialConfigBar v-else v-model="config" :disabled="running" show-timeout />
      <div style="margin-top: 6px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="status.lastError" class="muted" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
    </div>
    <div class="section-card">
      <div class="section-title">{{ tr('主站 AFN 指令 (Q/GDW 1376.1-2013)', 'Master AFN Commands (Q/GDW 1376.1-2013)') }}</div>
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <el-select v-model="afn" style="width: 280px">
          <el-option v-for="o in afnOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-input v-model="payloadHex" class="mono" :placeholder="tr('可选数据单元 HEX (留空按 AFN 使用默认 DA/DT)', 'Optional data unit HEX (empty uses default DA/DT)')" style="width: 320px" clearable />
        <el-button type="primary" @click="sendAfn(afn)">{{ tr('发送 AFN 请求', 'Send AFN Request') }}</el-button>
      </div>
    </div>
    <div v-if="lastResult" class="section-card">
      <div class="section-title">{{ tr('应答：', 'Reply: ') }}{{ lastResult.summary }}</div>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
        <div><div class="muted">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
        <div><div class="muted">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex }}</div></div>
      </div>
    </div>
  </div>
</template>
