<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 9000, st: '31', pw: '123456', mn: '88888880000001' })
const form = reactive({ cn: '2011', cp: 'DataTime=20261221210000;a21026-Rtd=12.5,a21026-Flag=N;a34013-Rtd=25.4,a34013-Flag=N', needAck: true })
const acks = ref([])

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { const s = await invoke('get_snapshot'); if (s?.acks) acks.value = s.acks }
async function onSend() { try { await invoke('send', { ...form }); ElMessage.success(`已上报 CN=${form.cn}`) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('hj212:acks', (l) => { if (Array.isArray(l)) acks.value = l }))
  timer = setInterval(loadSnapshot, 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="65px">
      <el-form-item label="平台IP"><el-input v-model="config.host" style="width:120px" :disabled="running" /></el-form-item>
      <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="ST"><el-input v-model="config.st" style="width:60px" class="mono" :disabled="running" /></el-form-item>
      <el-form-item label="PW"><el-input v-model="config.pw" style="width:90px" class="mono" :disabled="running" /></el-form-item>
      <el-form-item label="MN"><el-input v-model="config.mn" style="width:145px" class="mono" :disabled="running" /></el-form-item>
    </el-form>
  </div>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true">
      <el-form-item label="CN"><el-select v-model="form.cn" style="width:150px"><el-option value="2011" label="2011 实时数据" /><el-option value="2051" label="2051 分钟数据" /><el-option value="2061" label="2061 小时数据" /><el-option value="2031" label="2031 日数据" /><el-option value="3020" label="3020 报警日志" /></el-select></el-form-item>
      <el-form-item label="请求应答"><el-switch v-model="form.needAck" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onSend">发送报文</el-button></el-form-item>
    </el-form>
    <el-input v-model="form.cp" type="textarea" :rows="2" class="mono" placeholder="CP 字段内容（不含 &&）" />
  </div>
  <div class="section-title">收到平台应答 / 指令 ({{ acks.length }})</div>
  <el-table :data="acks" border stripe size="small" max-height="200" empty-text="暂无应答">
    <el-table-column prop="cn" label="CN" width="70" class-name="mono" />
    <el-table-column prop="qn" label="QN" width="160" class-name="mono" />
    <el-table-column prop="cp" label="CP" min-width="200" class-name="mono" />
  </el-table>
</template>
