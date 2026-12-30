<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('res')
const configPath = ref('')
const listenAddr = ref('')
const tcpAddr = ref('')
const resources = ref([])
const stats = reactive({ resources: 0, observers: 0, requests: 0, dedupHits: 0, notifications: 0, separateSent: 0, errors: 0 })
const config = reactive({
  host: '0.0.0.0', port: 5683, transport: 'both', enableTcp: true, enableMulticast: false,
  defaultBlockSize: 64, maxPayloadSize: 65536, ackTimeoutMs: 2000, maxRetransmit: 4,
  dedupLifetimeSec: 247, notifyCon: false, resources: [],
})
const notifyPath = ref('/sensors/temp')
const notifyPayload = ref('{"temp":28.3,"unit":"C","ok":true}')

function buildConfigPayload() {
  return {
    ...config,
    enableTcp: config.transport !== 'udp',
    port: Number(config.port), defaultBlockSize: Number(config.defaultBlockSize),
    maxPayloadSize: Number(config.maxPayloadSize), ackTimeoutMs: Number(config.ackTimeoutMs),
    maxRetransmit: Number(config.maxRetransmit), dedupLifetimeSec: Number(config.dedupLifetimeSec),
    resources: config.resources.map((r) => ({ ...r, contentFormat: Number(r.contentFormat || 0), maxAge: Number(r.maxAge || 60), separateDelayMs: Number(r.separateDelayMs || 0) })),
  }
}
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); if (!config.transport) config.transport = c.enableTcp ? 'both' : 'udp'; config.resources = Array.isArray(c.resources) ? c.resources.map((r) => ({ ...r })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  tcpAddr.value = s.tcpAddr || ''
  resources.value = Array.isArray(s.resources) ? s.resources : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onNotify() {
  try { await invoke('notify', { path: notifyPath.value, payload: notifyPayload.value }); ElMessage.success(tr('已更新并推送 Observe 通知', 'Updated and pushed Observe notification')); await loadSnapshot(false) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 coap-server.json', 'Saved coap-server.json')) } catch (e) { ElMessage.error(formatError(e)) }
}
function addRes() { config.resources.push({ path: '/new', contentFormat: 0, payload: 'ok', observable: true, writable: true, maxAge: 60, rt: '', title: '', separateDelayMs: 0 }) }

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
    <el-tab-pane :label="tr('资源与 Observe 推送', 'Resources & Observe')" name="res">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('资源 / 订阅者', 'Resources / Observers') }}</div><div class="stat-val ok">{{ resources.length }} / {{ stats.observers }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('请求 / 去重命中', 'Requests / Dedup Hits') }}</div><div class="stat-val">{{ stats.requests }} / {{ stats.dedupHits }}</div></div>
        <div class="stat-card"><div class="stat-label">Observe / Separate</div><div class="stat-val">{{ stats.notifications }} / {{ stats.separateSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误', 'Errors') }}</div><div class="stat-val" :class="stats.errors ? 'err' : ''">{{ stats.errors }}</div></div>
      </div>
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted mono">UDP:{{ listenAddr || config.port }} | TCP:{{ tcpAddr || (config.enableTcp ? config.port : tr('关', 'off')) }}</span>
          <el-input v-model="notifyPath" size="small" style="width: 135px" class="mono" />
          <el-input v-model="notifyPayload" size="small" style="width: 200px" class="mono" />
          <el-button size="small" type="primary" @click="onNotify">{{ tr('更新并推送 Observe', 'Update & Notify') }}</el-button>
        </div>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <el-table :data="resources" border stripe size="small" height="100%">
        <el-table-column prop="path" :label="tr('URI 路径', 'URI Path')" width="150" class-name="mono" />
        <el-table-column prop="contentFormat" label="CF" width="48" align="center" />
        <el-table-column prop="maxAge" label="MaxAge" width="68" align="center" />
        <el-table-column prop="rt" label="RT" width="100" class-name="mono" />
        <el-table-column :label="tr('Obs/写', 'Obs/RW')" width="74" align="center"><template #default="{ row }">{{ row.observable ? 'O' : '-' }}/{{ row.writable ? 'W' : 'R' }}</template></el-table-column>
        <el-table-column prop="separateDelayMs" label="Sep(ms)" width="72" align="center" />
        <el-table-column :label="tr('载荷', 'Payload')" min-width="220"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.payload }}</div></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'coap-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addRes">{{ tr('新增资源', 'Add Resource') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="136px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" style="width: 118px"><el-option value="both" label="TCP + UDP" /><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('默认分块(B)', 'Block Size (B)')"><el-input-number v-model="config.defaultBlockSize" :min="16" :max="1024" :step="16" /></el-form-item>
          <el-form-item :label="tr('最大载荷(B)', 'Max Payload (B)')"><el-input-number v-model="config.maxPayloadSize" :min="64" :max="1048576" /></el-form-item>
          <el-form-item label="ACK_TIMEOUT"><el-input-number v-model="config.ackTimeoutMs" :min="200" :max="10000" /></el-form-item>
          <el-form-item :label="tr('组播224.0.1.187', 'Multicast 224.0.1.187')"><el-switch v-model="config.enableMulticast" /></el-form-item>
          <el-form-item label="CON Observe"><el-switch v-model="config.notifyCon" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.resources" border stripe size="small" max-height="260">
        <el-table-column :label="tr('路径', 'Path')" width="140"><template #default="{ row }"><el-input v-model="row.path" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="CF" width="60"><template #default="{ row }"><el-input-number v-model="row.contentFormat" :min="0" :max="65535" size="small" controls-position="right" style="width: 48px" /></template></el-table-column>
        <el-table-column label="RT" width="95"><template #default="{ row }"><el-input v-model="row.rt" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('载荷', 'Payload')" min-width="170"><template #default="{ row }"><el-input v-model="row.payload" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="Obs" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.observable" /></template></el-table-column>
        <el-table-column :label="tr('可写', 'Write')" width="62" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column label="Sep(ms)" width="74"><template #default="{ row }"><el-input-number v-model="row.separateDelayMs" :min="0" :step="50" size="small" controls-position="right" style="width: 58px" /></template></el-table-column>
        <el-table-column :label="tr('删', 'Del')" width="52"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.resources.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
