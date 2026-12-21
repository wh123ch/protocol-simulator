<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('dm')
const configPath = ref('')
const listenAddr = ref('')
const dm = ref([])
const edit = reactive({ area: 'DM', addr: 0, value: 100 })
const config = reactive({ host: '0.0.0.0', port: 9600, transport: 'tcp', serverNode: 10, model: 'CJ2M-CPU33' })

function buildConfigPayload() { return { ...config, port: Number(config.port), serverNode: Number(config.serverNode) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (Array.isArray(s.dm)) dm.value = s.dm.map((v, i) => ({ addr: `D${i}`, val: v, hex: '0x' + v.toString(16).toUpperCase().padStart(4, '0') }))
}
async function onWriteWord() { try { await invoke('write_word', { area: edit.area, addr: Number(edit.addr), value: Number(edit.value) }); await loadSnapshot(false); ElMessage.success('已写入') } catch (e) { ElMessage.error(formatError(e)) } }
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 fins-server.json') } catch (e) { ElMessage.error(formatError(e)) } }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="DM 内存区 (D0~D119)" name="dm">
      <div class="toolbar">
        <span class="muted mono">{{ config.transport.toUpperCase() }}: {{ listenAddr || config.port }} | Node={{ config.serverNode }} ({{ config.model }})</span>
        <div class="toolbar-group">
          <el-select v-model="edit.area" size="small" style="width:70px"><el-option value="DM" label="DM" /><el-option value="CIO" label="CIO" /><el-option value="WR" label="WR" /><el-option value="HR" label="HR" /></el-select>
          <el-input-number v-model="edit.addr" :min="0" :max="1023" size="small" controls-position="right" style="width:75px" />
          <el-input-number v-model="edit.value" :min="0" :max="65535" size="small" controls-position="right" style="width:85px" />
          <el-button size="small" type="primary" @click="onWriteWord">写入</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)" />
        </div>
      </div>
      <el-table :data="dm" border stripe size="small" max-height="310">
        <el-table-column prop="addr" label="地址" width="85" class-name="mono" />
        <el-table-column prop="val" label="十进制" width="110" class-name="mono" />
        <el-table-column prop="hex" label="十六进制" min-width="110" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'fins-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="85px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width:90px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="本机 Node"><el-input-number v-model="config.serverNode" :min="1" :max="254" /></el-form-item>
          <el-form-item label="型号"><el-input v-model="config.model" style="width:150px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
