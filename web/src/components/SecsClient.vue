<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5000, sessionId: 1, timeoutMs: 3000, linktestSec: 30, autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, selected: false, state: 'stopped', lastError: '' })
const result = ref('')
const hostCmd = ref('START')
const termText = ref('Hello Equipment')
const inbox = ref([])

const statusLabel = computed(() => {
  if (status.selected) return 'SELECTED'
  switch (status.state) {
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '未连接'
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), sessionId: Number(config.sessionId), timeoutMs: Number(config.timeoutMs), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  inbox.value = Array.isArray(s.inbox) ? s.inbox : []
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success('已触发重新连接') } catch (e) { ElMessage.error(formatError(e)) } }
async function onLinktest() {
  try { await invoke('linktest'); ElMessage.success('Linktest.rsp 正常') } catch (e) { ElMessage.error(formatError(e)) }
}
async function sendSF(stream, fn, body = null) {
  try { const r = await invoke('send_sf', { stream, fn, body }); result.value = `${r.sf}\n${r.sml}` } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('secs:inbox', (l) => { if (Array.isArray(l)) inbox.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="目标 IP"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item label="TCP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item label="SessionID"><el-input-number v-model="config.sessionId" :min="0" :max="65535" style="width:85px" controls-position="right" :disabled="running" /></el-form-item>
      <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" label="自动重连" /></el-form-item>
      <el-form-item label="重连(ms)"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.selected, reconnecting: !status.selected && status.state === 'reconnecting', disconnected: !status.selected && status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
    </div>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <div class="toolbar-group" style="margin-bottom:6px;flex-wrap:wrap">
      <el-button size="small" :disabled="!running" @click="onLinktest">Linktest</el-button>
      <el-button size="small" type="primary" :disabled="!running" @click="sendSF(1, 13, { type: 'L', items: [] })">S1F13 建立通信</el-button>
      <el-button size="small" :disabled="!running" @click="sendSF(1, 1)">S1F1 在线查询</el-button>
      <el-button size="small" :disabled="!running" @click="sendSF(1, 3, { type: 'L', items: [] })">S1F3 全部 SVID</el-button>
      <el-button size="small" :disabled="!running" @click="sendSF(1, 11, { type: 'L', items: [] })">S1F11 变量列表</el-button>
      <el-button size="small" :disabled="!running" @click="sendSF(2, 13, { type: 'L', items: [] })">S2F13 查 ECID</el-button>
      <el-button size="small" :disabled="!running" @click="sendSF(2, 17)">S2F17 查时间</el-button>
    </div>
    <div style="display:flex;gap:6px;margin-bottom:6px">
      <el-input v-model="hostCmd" size="small" style="width:120px" placeholder="START/STOP" />
      <el-button size="small" type="warning" :disabled="!running" @click="sendSF(2, 41, { type: 'L', items: [{ type: 'A', value: hostCmd }, { type: 'L', items: [] }] })">S2F41 主机指令</el-button>
      <el-input v-model="termText" size="small" style="width:160px" />
      <el-button size="small" :disabled="!running" @click="sendSF(10, 3, { type: 'L', items: [{ type: 'B', value: '00' }, { type: 'A', value: termText }] })">S10F3 终端消息</el-button>
    </div>
    <el-input v-model="result" type="textarea" :rows="4" readonly class="mono" placeholder="SML 应答预览" />
  </div>
  <div class="section-title">收到设备端主动报文 S6F11 / S5F1 ({{ inbox.length }})</div>
  <el-table :data="inbox" border stripe size="small" max-height="160" empty-text="暂无事件/报警">
    <el-table-column prop="time" label="时间" width="95" class-name="mono" />
    <el-table-column prop="sf" label="SxFy" width="75" class-name="mono" />
    <el-table-column prop="sml" label="SML 内容" min-width="220" class-name="mono" />
  </el-table>
</template>
