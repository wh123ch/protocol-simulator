<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 9600, transport: 'tcp', serverNode: 10, clientNode: 0 })
const form = reactive({ area: 'DM', start: 100, count: 4, writeVals: '42, 99' })
const result = ref('')

function buildConfigPayload() { return { ...config, port: Number(config.port), serverNode: Number(config.serverNode), clientNode: Number(config.clientNode) } }
defineExpose({ buildConfigPayload })

async function onRead() { try { const r = await invoke('read', { area: form.area, start: Number(form.start), count: Number(form.count) }); result.value = `READ ${form.area}${form.start} (${form.count}) => [${(r.values || []).join(', ')}]` } catch (e) { ElMessage.error(formatError(e)) } }
async function onWrite() {
  const vals = form.writeVals.split(/[,\s]+/).filter(Boolean).map((x) => Number(x))
  try { await invoke('write', { area: form.area, start: Number(form.start), values: vals }); ElMessage.success('写入成功') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onModel() { try { const r = await invoke('model'); result.value = `Controller Model => ${r.model}` } catch (e) { ElMessage.error(formatError(e)) } }
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="75px">
      <el-form-item label="PLC IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="传输"><el-select v-model="config.transport" style="width:85px" :disabled="running"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
      <el-form-item label="Srv Node"><el-input-number v-model="config.serverNode" :min="1" :max="254" :disabled="running" style="width:80px" /></el-form-item>
    </el-form>
  </div>
  <div class="section-card">
    <el-form size="small" :inline="true">
      <el-form-item label="区域"><el-select v-model="form.area" style="width:80px"><el-option value="DM" label="DM" /><el-option value="CIO" label="CIO" /><el-option value="WR" label="WR" /><el-option value="HR" label="HR" /></el-select></el-form-item>
      <el-form-item label="起始"><el-input-number v-model="form.start" :min="0" style="width:90px" /></el-form-item>
      <el-form-item label="字数"><el-input-number v-model="form.count" :min="1" :max="120" style="width:80px" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onRead">0101 读取</el-button><el-button :disabled="!running" @click="onModel">0501 读型号</el-button></el-form-item>
    </el-form>
    <div style="display:flex;gap:6px;margin-bottom:8px"><el-input v-model="form.writeVals" size="small" class="mono" placeholder="逗号分隔 uint16 值，如 42, 99" /><el-button size="small" type="warning" :disabled="!running" @click="onWrite">0102 写入</el-button></div>
    <div v-if="result" class="mono" style="font-size:13px">{{ result }}</div>
  </div>
</template>
