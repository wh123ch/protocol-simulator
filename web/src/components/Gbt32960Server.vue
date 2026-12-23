<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('vehicles')
const configPath = ref('')
const defaultConfigPath = ref('')
const vehicles = ref([])
const stats = reactive({ activeConns: 0, vehicles: 0, totalRx: 0, totalTx: 0 })
const config = reactive({ host: '0.0.0.0', port: 32960, transport: 'tcp' })
function buildConfigPayload() { return { ...config, port: Number(config.port) || 32960 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) Object.assign(config, s.config)
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    if (Array.isArray(s?.vehicles)) vehicles.value = s.vehicles
    if (s?.stats) Object.assign(stats, s.stats)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success('配置已保存') } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 GB/T 32960 配置文件', '*.json')
    if (c) {
      await invoke('load_config_file', { path: c })
      await loadSnapshot(true)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('gbt32960-server.json', '*.json')
    if (c) {
      const r = await invoke('save_config_file', { path: c, config: buildConfigPayload() })
      configPath.value = r?.configPath || c
      ElMessage.success('配置已另存')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path')
    await loadSnapshot(true)
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('gbt32960:data', (p) => { if (Array.isArray(p?.vehicles)) vehicles.value = p.vehicles; if (p?.stats) Object.assign(stats, p.stats) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="新能源车辆实时状态" name="vehicles">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">活跃连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">车辆数</div><div class="stat-val">{{ stats.vehicles }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="vehicles" height="100%" border stripe empty-text="等待 T-BOX 车辆登入/上报...">
          <el-table-column prop="vin" label="VIN" width="185" class-name="mono" />
          <el-table-column label="状态" width="75" align="center"><template #default="{ row }"><el-tag :type="row.online ? 'success' : 'info'" size="small">{{ row.online ? '在线' : '登出' }}</el-tag></template></el-table-column>
          <el-table-column prop="speed" label="车速(km/h)" width="100" class-name="mono" />
          <el-table-column prop="soc" label="SOC(%)" width="80" class-name="mono" />
          <el-table-column prop="voltage" label="总电压(V)" width="96" class-name="mono" />
          <el-table-column prop="current" label="总电流(A)" width="96" class-name="mono" />
          <el-table-column prop="odo" label="里程(km)" width="96" class-name="mono" />
          <el-table-column prop="lat" label="纬度" width="105" class-name="mono" />
          <el-table-column prop="lon" label="经度" width="105" class-name="mono" />
          <el-table-column prop="reports" label="上报数" width="80" align="right" class-name="mono" />
          <el-table-column prop="lastSeen" label="最后上报" min-width="95" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (gbt32960-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>
      <div class="section-card">
        <div class="section-title">监听参数</div>
        <el-form inline label-width="96px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 120px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
