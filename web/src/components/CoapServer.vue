<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('res')
const configPath = ref('')
const listenAddr = ref('')
const resources = ref([])
const stats = reactive({ resources: 0, observers: 0, requests: 0, notifications: 0, errors: 0 })
const config = reactive({ host: '0.0.0.0', port: 5683, defaultBlockSize: 64, resources: [] })
const notifyPath = ref('/sensors/temp')
const notifyPayload = ref('{"temp":28.3,"unit":"C"}')

function buildConfigPayload() { return { ...config, resources: config.resources.map((r) => ({ ...r })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.resources = Array.isArray(c.resources) ? c.resources.map((r) => ({ ...r })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  resources.value = Array.isArray(s.resources) ? s.resources : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onNotify() {
  try { await invoke('notify', { path: notifyPath.value, payload: notifyPayload.value }); ElMessage.success('已更新并推送 Observe 通知'); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 coap-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
function addRes() { config.resources.push({ path: '/new', contentFormat: 0, payload: 'ok', observable: true, writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('coap:resources', (l) => { if (Array.isArray(l)) resources.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="资源与 Observe 推送" name="res">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">资源数 / 订阅者</div><div class="stat-val ok">{{ resources.length }} / {{ stats.observers }}</div></div>
        <div class="stat-card"><div class="stat-label">总请求</div><div class="stat-val">{{ stats.requests }}</div></div>
        <div class="stat-card"><div class="stat-label">Observe 推送</div><div class="stat-val">{{ stats.notifications }}</div></div>
        <div class="stat-card"><div class="stat-label">错误</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted mono">{{ listenAddr || `${config.host}:${config.port}` }}</span>
          <el-input v-model="notifyPath" size="small" style="width: 150px" class="mono" />
          <el-input v-model="notifyPayload" size="small" style="width: 210px" class="mono" />
          <el-button size="small" type="primary" @click="onNotify">更新并推送 Observe</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
      </div>
      <el-table :data="resources" border stripe size="small" height="100%">
        <el-table-column prop="path" label="URI 路径" width="170" class-name="mono" />
        <el-table-column prop="contentFormat" label="CF" width="60" align="center" />
        <el-table-column label="Obs" width="55" align="center"><template #default="{ row }">{{ row.observable ? '✓' : '' }}</template></el-table-column>
        <el-table-column label="载荷" min-width="260"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.payload }}</div></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'coap-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addRes">新增资源</el-button><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="100px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 130px" /></el-form-item>
          <el-form-item label="UDP 端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="默认分块(B)"><el-input-number v-model="config.defaultBlockSize" :min="16" :max="1024" :step="16" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.resources" border stripe size="small" max-height="260">
        <el-table-column label="路径" width="160"><template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="载荷" min-width="200"><template #default="{ row }"><el-input v-model="row.payload" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="可观测" width="65" align="center"><template #default="{ row }"><el-checkbox v-model="row.observable" /></template></el-table-column>
        <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.resources.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
