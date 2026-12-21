<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5000, frameType: '3E' })
const form = reactive({ device: 'D', start: 0, count: 4, writeVals: '77, 88' })
const result = ref('')

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function onReadWords() { try { const r = await invoke('read_words', { device: form.device, start: Number(form.start), count: Number(form.count) }); result.value = `READ WORD ${form.device}${form.start} => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) } }
async function onWriteWords() {
  const vals = form.writeVals.split(/[,\s]+/).filter(Boolean).map((x) => Number(x))
  try { await invoke('write_words', { device: form.device, start: Number(form.start), values: vals }); ElMessage.success('批量字写入成功') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReadBits() { try { const r = await invoke('read_bits', { device: form.device, start: Number(form.start), count: Number(form.count) }); result.value = `READ BIT ${form.device}${form.start} => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) } }
async function onModel() { try { const r = await invoke('model'); result.value = `CPU Model => ${r.model}` } catch (e) { ElMessage.error(formatError(e)) } }
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="PLC IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="TCP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="帧类型"><el-select v-model="config.frameType" style="width:85px" :disabled="running"><el-option value="3E" label="3E" /><el-option value="4E" label="4E" /></el-select></el-form-item>
    </el-form>
  </div>
  <div class="section-card">
    <el-form size="small" :inline="true">
      <el-form-item label="软元件"><el-select v-model="form.device" style="width:80px"><el-option value="D" label="D" /><el-option value="W" label="W" /><el-option value="R" label="R" /><el-option value="ZR" label="ZR" /><el-option value="M" label="M (位)" /><el-option value="X" label="X (位)" /><el-option value="Y" label="Y (位)" /><el-option value="B" label="B (位)" /></el-select></el-form-item>
      <el-form-item label="起始"><el-input-number v-model="form.start" :min="0" style="width:90px" /></el-form-item>
      <el-form-item label="点数"><el-input-number v-model="form.count" :min="1" :max="120" style="width:80px" /></el-form-item>
      <el-form-item>
        <el-button type="primary" :disabled="!running" @click="onReadWords">0401 读字</el-button>
        <el-button :disabled="!running" @click="onReadBits">0401 读位</el-button>
        <el-button :disabled="!running" @click="onModel">0101 型号</el-button>
      </el-form-item>
    </el-form>
    <div style="display:flex;gap:6px;margin-bottom:8px"><el-input v-model="form.writeVals" size="small" class="mono" placeholder="逗号分隔 uint16 值" /><el-button size="small" type="warning" :disabled="!running" @click="onWriteWords">1401 写字</el-button></div>
    <div v-if="result" class="mono" style="font-size:13px">{{ result }}</div>
  </div>
</template>
