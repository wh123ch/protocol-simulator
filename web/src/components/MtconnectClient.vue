<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const config = reactive({ host: '127.0.0.1', port: 5000 })
const customPath = ref('/current')
const xmlOut = ref('')

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function fetchPath(path) {
  customPath.value = path
  try { const r = await invoke('fetch', { path }); xmlOut.value = r.xml || '' } catch (e) { ElMessage.error(formatError(e)) }
}
</script>

<template>
  <div class="section-card" style="margin-bottom:8px">
    <el-form size="small" :inline="true" label-width="88px">
      <el-form-item label="Agent IP"><el-input v-model="config.host" style="width:130px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('HTTP 端口', 'HTTP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
    </el-form>
  </div>
  <div class="section-card">
    <div class="toolbar-group" style="margin-bottom:8px">
      <el-button size="small" type="primary" :disabled="!running" @click="fetchPath('/probe')">GET /probe</el-button>
      <el-button size="small" :disabled="!running" @click="fetchPath('/current')">GET /current</el-button>
      <el-button size="small" :disabled="!running" @click="fetchPath('/sample?from=1&count=50')">GET /sample</el-button>
      <el-button size="small" :disabled="!running" @click="fetchPath('/assets')">GET /assets</el-button>
      <el-input v-model="customPath" size="small" style="width:180px" class="mono" />
      <el-button size="small" :disabled="!running" @click="fetchPath(customPath)">{{ tr('请求', 'Fetch') }}</el-button>
    </div>
    <el-input v-model="xmlOut" type="textarea" :rows="14" readonly class="mono" :placeholder="tr('MTConnect XML 响应', 'MTConnect XML response')" />
  </div>
</template>
