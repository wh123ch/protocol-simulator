<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 4059, clientWPort: 16, serverWPort: 1, password: '', maxPduSize: 1024, timeoutMs: 3000 })
const status = reactive({ connected: false, associated: false })
const form = reactive({ classId: 3, obis: '1.0.1.8.0.255', attr: 2, type: 'uint32', val: '8000', method: 1, result: '' })

function buildConfigPayload() { return { ...config, port: Number(config.port), clientWPort: Number(config.clientWPort), serverWPort: Number(config.serverWPort), maxPduSize: Number(config.maxPduSize), timeoutMs: Number(config.timeoutMs) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() { const s = await invoke('get_snapshot'); if (s?.status) Object.assign(status, s.status) }
async function onGet() {
  try { const r = await invoke('get', { classId: Number(form.classId), obis: form.obis, attr: Number(form.attr) }); form.result = `GET ${form.obis} attr${form.attr} => (${r.type}) ${r.val}` } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSet() {
  try { await invoke('set', { classId: Number(form.classId), obis: form.obis, attr: Number(form.attr), value: { type: form.type, val: form.val } }); ElMessage.success('SET 成功') } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAction() {
  try { await invoke('action', { classId: Number(form.classId), obis: form.obis, method: Number(form.method) }); ElMessage.success('ACTION 成功') } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(); timer = setInterval(loadSnapshot, 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="82px">
      <el-form-item label="目标 IP"><el-input v-model="config.host" style="width:125px" :disabled="running" /></el-form-item>
      <el-form-item label="TCP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item label="LLS 密码"><el-input v-model="config.password" style="width:115px" :disabled="running" placeholder="可选" /></el-form-item>
      <el-form-item label="Client/Srv WP">
        <el-input-number v-model="config.clientWPort" :min="1" style="width:70px" controls-position="right" :disabled="running" />
        <span style="margin:0 4px">/</span>
        <el-input-number v-model="config.serverWPort" :min="1" style="width:70px" controls-position="right" :disabled="running" />
      </el-form-item>
      <el-form-item><el-tag :type="status.associated ? 'success' : 'info'" size="small">{{ status.associated ? '已建立关联 (AARE)' : '未连接' }}</el-tag></el-form-item>
    </el-form>
  </div>
  <div class="section-card">
    <div class="section-title">xDLMS GET (0xC0) / SET (0xC1) / ACTION (0xC3)</div>
    <el-form size="small" :inline="true">
      <el-form-item label="Class ID"><el-input-number v-model="form.classId" :min="1" style="width:85px" /></el-form-item>
      <el-form-item label="OBIS"><el-input v-model="form.obis" style="width:140px" class="mono" /></el-form-item>
      <el-form-item label="Attr"><el-input-number v-model="form.attr" :min="1" :max="20" style="width:70px" /></el-form-item>
      <el-form-item><el-button type="primary" :disabled="!running" @click="onGet">GET 读取</el-button></el-form-item>
    </el-form>
    <el-form size="small" :inline="true">
      <el-form-item label="类型"><el-select v-model="form.type" style="width:95px"><el-option value="uint32" label="uint32" /><el-option value="int32" label="int32" /><el-option value="float32" label="float32" /><el-option value="bool" label="bool" /><el-option value="string" label="string" /></el-select></el-form-item>
      <el-form-item label="值"><el-input v-model="form.val" style="width:130px" class="mono" /></el-form-item>
      <el-form-item><el-button type="warning" :disabled="!running" @click="onSet">SET 写入</el-button></el-form-item>
      <el-form-item label="Method"><el-input-number v-model="form.method" :min="1" :max="10" style="width:70px" /></el-form-item>
      <el-form-item><el-button type="danger" :disabled="!running" @click="onAction">ACTION 执行</el-button></el-form-item>
    </el-form>
    <div v-if="form.result" class="mono" style="margin-top:8px;font-size:13px">{{ form.result }}</div>
    <div class="muted" style="margin-top:8px;font-size:12px">常用示例：Class=3 OBIS=1.0.1.8.0.255（总电能）、1.0.32.7.0.255（电压）、Class=70 OBIS=0.0.96.3.10.255（Method 1=分闸 / 2=合闸）</div>
  </div>
</template>
