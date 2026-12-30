<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 9000, st: '31', pw: '123456', mn: '88888880000001', autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const form = reactive({ cn: '2011', cp: 'DataTime=20261221210000;a21026-Rtd=12.5,a21026-Flag=N;a34013-Rtd=25.4,a34013-Flag=N', needAck: true })
const acks = ref([])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Disconnected')
  }
})

function buildConfigPayload() { return { ...config, port: Number(config.port), reconnectIntervalMs: Number(config.reconnectIntervalMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  if (s.acks) acks.value = s.acks
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSend() { try { await invoke('send', { ...form }); ElMessage.success(tr(`已上报 CN=${form.cn}`, `Reported CN=${form.cn}`)) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('hj212:acks', (l) => { if (Array.isArray(l)) acks.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="96px">
      <el-form-item :label="tr('平台IP', 'Platform IP')"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item label="ST"><el-input v-model="config.st" style="width:55px" class="mono" :disabled="running" /></el-form-item>
      <el-form-item label="PW"><el-input v-model="config.pw" style="width:85px" class="mono" :disabled="running" /></el-form-item>
      <el-form-item label="MN"><el-input v-model="config.mn" style="width:140px" class="mono" :disabled="running" /></el-form-item>
      <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
      <el-form-item :label="tr('重连(ms)', 'Retry (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true">
      <el-form-item label="CN"><el-select v-model="form.cn" style="width:190px"><el-option value="2011" :label="tr('2011 实时数据', '2011 Real-time Data')" /><el-option value="2051" :label="tr('2051 分钟数据', '2051 Minute Data')" /><el-option value="2061" :label="tr('2061 小时数据', '2061 Hourly Data')" /><el-option value="2031" :label="tr('2031 日数据', '2031 Daily Data')" /><el-option value="3020" :label="tr('3020 报警日志', '3020 Alarm Log')" /></el-select></el-form-item>
      <el-form-item :label="tr('请求应答', 'Request ACK')"><el-switch v-model="form.needAck" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onSend">{{ tr('发送报文', 'Send Frame') }}</el-button></el-form-item>
    </el-form>
    <el-input v-model="form.cp" type="textarea" :rows="2" class="mono" :placeholder="tr('CP 字段内容（不含 &&）', 'CP field content (without &&)')" />
  </div>
  <div class="section-title">{{ tr('收到平台应答 / 指令', 'Platform ACKs / Commands') }} ({{ acks.length }})</div>
  <el-table :data="acks" border stripe size="small" max-height="200" :empty-text="tr('暂无应答', 'No ACKs yet')">
    <el-table-column prop="cn" label="CN" width="70" class-name="mono" />
    <el-table-column prop="qn" label="QN" width="160" class-name="mono" />
    <el-table-column prop="cp" label="CP" min-width="200" class-name="mono" />
  </el-table>
</template>
