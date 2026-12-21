<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('vars')
const configPath = ref('')
const listenAddr = ref('')
const stats = reactive({ sessions: 0, commands: 0, keepAliv: 0, errors: 0 })
const config = reactive({
  host: '0.0.0.0', port: 5094, transport: 'tcp', manufacturerId: 38, deviceType: 78, deviceId: 0x123456,
  pollingAddr: 0, tag: 'TT-101', descriptor: 'REACTOR TEMP', message: 'PROTOSIM HART-IP REV7',
  finalAssembly: 1001, loopCurrentMa: 12.0, pv: 50.25, pvUnit: 32, sv: 1.013, svUnit: 7,
  tv: 24.5, tvUnit: 32, qv: 100.0, qvUnit: 57, lowerRange: 0, upperRange: 100, writeProtect: false, additionalState: 0,
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port), manufacturerId: Number(config.manufacturerId), deviceType: Number(config.deviceType),
    deviceId: Number(config.deviceId), pollingAddr: Number(config.pollingAddr), finalAssembly: Number(config.finalAssembly),
    loopCurrentMa: Number(config.loopCurrentMa), pv: Number(config.pv), sv: Number(config.sv), tv: Number(config.tv), qv: Number(config.qv),
    pvUnit: Number(config.pvUnit), svUnit: Number(config.svUnit), tvUnit: Number(config.tvUnit), qvUnit: Number(config.qvUnit),
    lowerRange: Number(config.lowerRange), upperRange: Number(config.upperRange), additionalState: Number(config.additionalState),
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.stats) Object.assign(stats, s.stats)
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 hart-ip-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="仪表状态与变量" name="vars">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">会话数</div><div class="stat-val ok">{{ stats.sessions }}</div></div>
        <div class="stat-card"><div class="stat-label">HART 命令</div><div class="stat-val">{{ stats.commands }}</div></div>
        <div class="stat-card"><div class="stat-label">KeepAlive</div><div class="stat-val">{{ stats.keepAliv }}</div></div>
        <div class="stat-card"><div class="stat-label">错误</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="section-card">
        <div class="toolbar"><span class="muted mono">{{ config.transport.toUpperCase() }}: {{ listenAddr || config.port }} | Tag: {{ config.tag }}</span><el-button size="small" type="primary" @click="onSave">应用并保存</el-button></div>
        <el-form size="small" :inline="true" label-width="90px">
          <el-form-item label="PV (主变量)"><el-input-number v-model="config.pv" :precision="2" /></el-form-item>
          <el-form-item label="SV (次变量)"><el-input-number v-model="config.sv" :precision="3" /></el-form-item>
          <el-form-item label="TV (三变量)"><el-input-number v-model="config.tv" :precision="2" /></el-form-item>
          <el-form-item label="QV (四变量)"><el-input-number v-model="config.qv" :precision="2" /></el-form-item>
          <el-form-item label="环路电流 mA"><el-input-number v-model="config.loopCurrentMa" :precision="2" /></el-form-item>
          <el-form-item label="写保护"><el-switch v-model="config.writeProtect" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'hart-ip-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="95px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width:90px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Tag (8字)"><el-input v-model="config.tag" style="width:110px" class="mono" /></el-form-item>
          <el-form-item label="Descriptor"><el-input v-model="config.descriptor" style="width:160px" class="mono" /></el-form-item>
          <el-form-item label="Message"><el-input v-model="config.message" style="width:220px" class="mono" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
