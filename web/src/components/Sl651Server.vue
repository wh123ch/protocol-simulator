<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('station')
const configPath = ref('')
const defaultConfigPath = ref('')
const passwordHex = ref('1234')
const stats = reactive({ activeConns: 0, totalRx: 0, totalTx: 0, lastSummary: '' })
const config = reactive({ host: '0.0.0.0', port: 6510, transport: 'tcp', centerAddr: 1, station: '0012345678', password: 0x1234, waterLevel: 12.345, rainfall: 25.4, voltage: 12.6 })
function syncPwdFromConfig() { passwordHex.value = Number(config.password || 0).toString(16).toUpperCase().padStart(4, '0') }
function parsePwdHex() {
  const clean = String(passwordHex.value || '').replace(/[^0-9a-fA-F]/g, '')
  const v = parseInt(clean || '0', 16)
  return Number.isFinite(v) ? (v & 0xFFFF) : 0x1234
}
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6510, centerAddr: Number(config.centerAddr) || 1, password: parsePwdHex() } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) { Object.assign(config, s.config); syncPwdFromConfig() }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    if (s?.stats) Object.assign(stats, s.stats)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success('配置已保存并实时生效') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 SL 651 配置文件', '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('sl651-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => { await loadSnapshot(true); unsubs.push(onEvent('sl651:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="水文监测站要素" name="station">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ config.transport === 'udp' ? 'UDP模式' : 'TCP连接' }}</div><div class="stat-val ok">{{ config.transport === 'udp' ? (running ? '监听中' : '未启动') : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="105px">
          <el-form-item label="中心站地址"><el-input-number v-model="config.centerAddr" :min="1" :max="255" style="width: 100px" /></el-form-item>
          <el-form-item label="遥测站(10位BCD)"><el-input v-model="config.station" class="mono" style="width: 135px" /></el-form-item>
          <el-form-item label="密码(HEX)"><el-input v-model="passwordHex" maxlength="4" class="mono" placeholder="1234" style="width: 90px" /></el-form-item>
          <el-form-item label="河道水位(m)"><el-input-number v-model="config.waterLevel" :precision="3" :step="0.1" style="width: 120px" /></el-form-item>
          <el-form-item label="降水量(mm)"><el-input-number v-model="config.rainfall" :precision="1" :step="1" style="width: 110px" /></el-form-item>
          <el-form-item label="电源电压(V)"><el-input-number v-model="config.voltage" :precision="2" :step="0.1" style="width: 110px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存水文要素</el-button>
        <div v-if="stats.lastSummary" class="muted mono" style="margin-top: 8px; font-size: 12px">最近报文：{{ stats.lastSummary }}</div>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (sl651-server.json)</span></div>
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
