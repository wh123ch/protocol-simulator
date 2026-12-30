<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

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
  try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success(tr('配置已保存', 'Config saved')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 GB/T 32960 配置文件', 'Select GB/T 32960 Config File'), '*.json')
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
      ElMessage.success(tr('配置已另存', 'Config saved as'))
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
    <el-tab-pane :label="tr('新能源车辆实时状态', 'EV Real-Time Status')" name="vehicles">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('车辆数', 'Vehicles') }}</div><div class="stat-val">{{ stats.vehicles }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="vehicles" height="100%" border stripe :empty-text="tr('等待 T-BOX 车辆登入/上报...', 'Waiting for T-BOX login/reports...')">
          <el-table-column prop="vin" label="VIN" width="185" class-name="mono" />
          <el-table-column :label="tr('状态', 'Status')" width="94" align="center"><template #default="{ row }"><el-tag :type="row.online ? 'success' : 'info'" size="small">{{ row.online ? tr('在线', 'Online') : tr('登出', 'Logout') }}</el-tag></template></el-table-column>
          <el-table-column prop="speed" :label="tr('车速(km/h)', 'Speed (km/h)')" width="114" class-name="mono" />
          <el-table-column prop="soc" label="SOC(%)" width="80" class-name="mono" />
          <el-table-column prop="voltage" :label="tr('总电压(V)', 'Voltage (V)')" width="108" class-name="mono" />
          <el-table-column prop="current" :label="tr('总电流(A)', 'Current (A)')" width="108" class-name="mono" />
          <el-table-column prop="odo" :label="tr('里程(km)', 'Odometer (km)')" width="120" class-name="mono" />
          <el-table-column prop="lat" :label="tr('纬度', 'Latitude')" width="105" class-name="mono" />
          <el-table-column prop="lon" :label="tr('经度', 'Longitude')" width="105" class-name="mono" />
          <el-table-column prop="reports" :label="tr('上报数', 'Reports')" width="86" align="right" class-name="mono" />
          <el-table-column prop="lastSeen" :label="tr('最后上报', 'Last Report')" min-width="108" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (gbt32960-server.json)', 'Default: protocolSim/gbt32960-server.json beside app binary') }}</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('监听参数', 'Listen Parameters') }}</div>
        <el-form inline label-width="112px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 120px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
