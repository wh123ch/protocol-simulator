<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('d')
const configPath = ref('')
const listenAddr = ref('')
const rows = ref([])
const config = reactive({ host: '0.0.0.0', port: 5000, transport: 'tcp', frameType: '3E', model: 'Q06UDVCPU' })

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (Array.isArray(s.d)) rows.value = s.d.map((v, i) => ({ addr: `D${i}`, val: v, hex: '0x' + v.toString(16).toUpperCase().padStart(4, '0') }))
}
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 mc-server.json', 'Saved mc-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('D 寄存器 (D0~D119)', 'D Registers (D0–D119)')" name="d">
      <div class="toolbar"><span class="muted mono">{{ (config.transport || 'tcp').toUpperCase() }}: {{ listenAddr || config.port }} | {{ config.frameType }} {{ tr('二进制帧', 'Binary Frame') }} | {{ config.model }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <el-table :data="rows" border stripe size="small" max-height="310">
        <el-table-column prop="addr" :label="tr('软元件', 'Device')" width="90" class-name="mono" />
        <el-table-column prop="val" :label="tr('十进制', 'Decimal')" width="110" class-name="mono" />
        <el-table-column prop="hex" :label="tr('十六进制', 'Hex')" min-width="110" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'mc-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="115px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" style="width:90px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
          <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('帧类型', 'Frame Type')"><el-select v-model="config.frameType" style="width:85px"><el-option value="3E" label="3E" /><el-option value="4E" label="4E" /></el-select></el-form-item>
          <el-form-item :label="tr('PLC 型号', 'PLC Model')"><el-input v-model="config.model" style="width:150px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
