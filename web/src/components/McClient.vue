<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5000, transport: 'tcp', frameType: '3E', autoReconnect: true, reconnectIntervalMs: 3000 })
const status = reactive({ connected: false, state: 'stopped', lastError: '' })
const form = reactive({ device: 'D', start: 0, count: 4, writeVals: '77, 88' })
const result = ref('')

const isBitDevice = computed(() => ['M', 'X', 'Y', 'B'].includes(form.device))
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
}
async function onReconnect() { try { await invoke('reconnect'); ElMessage.success(tr('已触发重新连接', 'Reconnect triggered')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onReadWords() { try { const r = await invoke('read_words', { device: form.device, start: Number(form.start), count: Number(form.count) }); result.value = `READ WORD ${form.device}${form.start} => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) } }
async function onWriteWords() {
  const vals = form.writeVals.split(/[,\s]+/).filter(Boolean).map((x) => Number(x))
  try { await invoke('write_words', { device: form.device, start: Number(form.start), values: vals }); ElMessage.success(tr('批量字写入成功', 'Batch word write succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReadBits() {
  if (!isBitDevice.value) { ElMessage.warning(tr('字软元件 (D/W/R/ZR) 不支持按位读取，请切换为 M/X/Y/B 或使用 0401 读字', 'Word devices (D/W/R/ZR) do not support bit read; switch to M/X/Y/B or use 0401 Read Word')); return }
  try { const r = await invoke('read_bits', { device: form.device, start: Number(form.start), count: Number(form.count) }); result.value = `READ BIT ${form.device}${form.start} => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) }
}
async function onModel() { try { const r = await invoke('model'); result.value = `CPU Model => ${r.model}` } catch (e) { ElMessage.error(formatError(e)) } }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 1500) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="105px">
      <el-form-item label="PLC IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width:100px" controls-position="right" /></el-form-item>
      <el-form-item :label="tr('传输协议', 'Transport')"><el-select v-model="config.transport" style="width:85px" :disabled="running"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
      <el-form-item :label="tr('帧类型', 'Frame Type')"><el-select v-model="config.frameType" style="width:75px" :disabled="running"><el-option value="3E" label="3E" /><el-option value="4E" label="4E" /></el-select></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'"><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto-Reconnect')" /></el-form-item>
      <el-form-item v-if="config.transport === 'tcp'" :label="tr('重连(ms)', 'Retry (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width:95px" /></el-form-item>
    </el-form>
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding-top:6px;border-top:1px dashed var(--border)">
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
        <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size:11px;color:var(--err)">{{ status.lastError }}</span>
      </div>
      <el-button v-if="config.transport === 'tcp'" size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
    </div>
  </div>
  <div class="section-card">
    <el-form size="small" :inline="true">
      <el-form-item :label="tr('软元件', 'Device')"><el-select v-model="form.device" style="width:110px"><el-option value="D" :label="tr('D (字)', 'D (Word)')" /><el-option value="W" :label="tr('W (字)', 'W (Word)')" /><el-option value="R" :label="tr('R (字)', 'R (Word)')" /><el-option value="ZR" :label="tr('ZR (字)', 'ZR (Word)')" /><el-option value="M" :label="tr('M (位)', 'M (Bit)')" /><el-option value="X" :label="tr('X (位)', 'X (Bit)')" /><el-option value="Y" :label="tr('Y (位)', 'Y (Bit)')" /><el-option value="B" :label="tr('B (位)', 'B (Bit)')" /></el-select></el-form-item>
      <el-form-item :label="tr('起始', 'Start')"><el-input-number v-model="form.start" :min="0" style="width:90px" /></el-form-item>
      <el-form-item :label="tr('点数', 'Count')"><el-input-number v-model="form.count" :min="1" :max="120" style="width:80px" /></el-form-item>
      <el-form-item>
        <el-button type="primary" :disabled="!running" @click="onReadWords">{{ tr('0401 读字', '0401 Read Word') }}</el-button>
        <el-tooltip :disabled="isBitDevice" :content="tr('字软元件 (D/W/R/ZR) 不支持 0401/0001 按位读取，请切换为 M/X/Y/B', 'Word devices (D/W/R/ZR) do not support 0401/0001 bit read; switch to M/X/Y/B')" placement="top">
          <span><el-button :disabled="!running || !isBitDevice" @click="onReadBits">{{ tr('0401 读位', '0401 Read Bit') }}</el-button></span>
        </el-tooltip>
        <el-button :disabled="!running" @click="onModel">{{ tr('0101 型号', '0101 Model') }}</el-button>
      </el-form-item>
    </el-form>
    <div style="display:flex;gap:6px;margin-bottom:8px"><el-input v-model="form.writeVals" size="small" class="mono" :placeholder="tr('逗号分隔 uint16 值', 'Comma-separated uint16 values')" /><el-button size="small" type="warning" :disabled="!running || !['D','W','R','ZR'].includes(form.device)" @click="onWriteWords">{{ tr('1401 写字', '1401 Write Word') }}</el-button></div>
    <div v-if="!isBitDevice" class="muted" style="font-size:12px;margin-bottom:6px">{{ tr(`提示：当前选中字软元件 ${form.device}，仅支持按字读写；如需 0401 读位，请切换为位软元件 M/X/Y/B。`, `Note: Selected word device ${form.device} supports word R/W only; switch to M/X/Y/B for 0401 bit read.`) }}</div>
    <div v-if="result" class="mono" style="font-size:13px">{{ result }}</div>
  </div>
</template>
