<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('station')
const configPath = ref('')
const defaultConfigPath = ref('')
const stats = reactive({ activeConns: 0, totalRx: 0, totalTx: 0, workMode: 1 })
const config = reactive({ host: '0.0.0.0', port: 6060, transport: 'tcp', region: '110100', station: 1, workMode: 1, flowRate: 45.6, totalWater: 12345.0, waterLevel: 3.45, voltage: 12.5 })
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6060, station: Number(config.station) || 1, workMode: Number(config.workMode) || 0 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) Object.assign(config, s.config)
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    if (s?.stats) Object.assign(stats, s.stats)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success('配置已保存并实时生效') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 SZY 206 配置文件', '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('szy206-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => { await loadSnapshot(true); unsubs.push(onEvent('szy206:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="水资源监测站参数" name="station">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ config.transport === 'udp' ? 'UDP模式' : 'TCP连接' }}</div><div class="stat-val ok">{{ config.transport === 'udp' ? (running ? '监听中' : '未启动') : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="105px">
          <el-form-item label="行政区划(BCD)"><el-input v-model="config.region" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item label="测站地址"><el-input-number v-model="config.station" :min="1" :max="65534" style="width: 110px" /></el-form-item>
          <el-form-item label="工作模式">
            <el-select v-model="config.workMode" style="width: 140px">
              <el-option :value="0" label="00H 兼容" />
              <el-option :value="1" label="01H 自报" />
              <el-option :value="2" label="02H 查询/应答" />
              <el-option :value="3" label="03H 调试/维修" />
            </el-select>
          </el-form-item>
          <el-form-item label="瞬时流量(m³/h)"><el-input-number v-model="config.flowRate" :min="-99999.999" :max="99999.999" :precision="3" :step="1" style="width: 130px" /></el-form-item>
          <el-form-item label="累计水量(m³)"><el-input-number v-model="config.totalWater" :min="0" :max="799999999" :precision="0" :step="10" style="width: 135px" /></el-form-item>
          <el-form-item label="水位(m)"><el-input-number v-model="config.waterLevel" :min="-9999.999" :max="9999.999" :precision="3" :step="0.1" style="width: 120px" /></el-form-item>
          <el-form-item label="电源电压(V)"><el-input-number v-model="config.voltage" :min="0" :max="99.99" :precision="2" :step="0.1" style="width: 110px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存站点数据</el-button>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (szy206-server.json)</span></div>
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
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
