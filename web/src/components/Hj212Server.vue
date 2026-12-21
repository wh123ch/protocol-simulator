<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('records')
const configPath = ref('')
const listenAddr = ref('')
const records = ref([])
const cmd = reactive({ cn: '1011', mn: '88888880000001', cp: '' })
const config = reactive({ host: '0.0.0.0', port: 9000, st: '91', pw: '123456', autoAck: true })

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  records.value = Array.isArray(s.records) ? s.records : []
}
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 hj212-server.json') } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendCmd() { try { await invoke('send_cmd', { ...cmd }); ElMessage.success(`已下发 CN=${cmd.cn}`) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('hj212:records', (l) => { if (Array.isArray(l)) records.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="接收记录与下发" name="records">
      <div class="section-card" style="margin-bottom:8px">
        <div class="toolbar"><span class="muted mono">TCP: {{ listenAddr || config.port }} | 自动回复 CN=9014/9011: {{ config.autoAck ? '开' : '关' }}</span></div>
        <el-form size="small" :inline="true">
          <el-form-item label="CN"><el-select v-model="cmd.cn" style="width:140px"><el-option value="1011" label="1011 读时间" /><el-option value="1012" label="1012 设时间" /><el-option value="2011" label="2011 取实时" /><el-option value="2012" label="2012 停实时" /><el-option value="2051" label="2051 取分钟" /></el-select></el-form-item>
          <el-form-item label="MN"><el-input v-model="cmd.mn" style="width:155px" class="mono" /></el-form-item>
          <el-form-item label="CP"><el-input v-model="cmd.cp" style="width:170px" class="mono" placeholder="可选" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!running" @click="onSendCmd">下发指令</el-button></el-form-item>
        </el-form>
      </div>
      <el-table :data="records" border stripe size="small" max-height="270" empty-text="等待数采仪上报">
        <el-table-column prop="time" label="时间" width="95" class-name="mono" />
        <el-table-column prop="cn" label="CN" width="60" class-name="mono" />
        <el-table-column prop="st" label="ST" width="50" class-name="mono" />
        <el-table-column prop="mn" label="MN" width="140" class-name="mono" />
        <el-table-column prop="cp" label="CP 数据" min-width="200" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'hj212-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="95px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item label="TCP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="ST"><el-input v-model="config.st" style="width:70px" class="mono" /></el-form-item>
          <el-form-item label="PW 口令"><el-input v-model="config.pw" style="width:110px" class="mono" /></el-form-item>
          <el-form-item label="自动应答"><el-switch v-model="config.autoAck" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
