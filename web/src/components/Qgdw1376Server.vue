<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('data')
const configPath = ref('')
const defaultConfigPath = ref('')
const stats = reactive({ activeConns: 0, totalRx: 0, totalTx: 0, heartbeatMin: 1 })
const config = reactive({ mode: 'tcp', host: '0.0.0.0', port: 9001, transport: 'tcp', portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, region: '1101', termId: 1, voltageA: 220.5, currentA: 15.2, activePower: 3.35 })
function buildConfigPayload() { return { ...config, port: Number(config.port) || 9001, termId: Number(config.termId) || 1, baudRate: Number(config.baudRate) || 9600, dataBits: Number(config.dataBits) || 8 } }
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
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 Q/GDW 1376.1 配置文件', 'Select Q/GDW 1376.1 config file'), '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('qgdw1376-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved config file as')) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Reset to default config'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => { await loadSnapshot(true); unsubs.push(onEvent('qgdw1376:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) })) })
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('集中器终端数据', 'Terminal Data')" name="data">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ config.mode === 'serial' ? tr('串口模式', 'Serial Mode') : tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ config.mode === 'serial' ? (running ? tr('已打开', 'Open') : tr('未打开', 'Closed')) : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('F1心跳周期(min)', 'F1 Heartbeat (min)') }}</div><div class="stat-val">{{ stats.heartbeatMin }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="132px">
          <el-form-item :label="tr('行政区划码', 'Region Code')"><el-input v-model="config.region" class="mono" style="width: 100px" /></el-form-item>
          <el-form-item :label="tr('终端地址', 'Terminal Addr')"><el-input-number v-model="config.termId" :min="1" :max="65535" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('A相电压(V)', 'Phase A Volt (V)')"><el-input-number v-model="config.voltageA" :min="0" :max="999.9" :precision="1" :step="1" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('A相电流(A)', 'Phase A Curr (A)')"><el-input-number v-model="config.currentA" :min="-799.999" :max="799.999" :precision="3" :step="0.5" style="width: 125px" /></el-form-item>
          <el-form-item :label="tr('有功功率(kW)', 'Active Power (kW)')"><el-input-number v-model="config.activePower" :min="-79.9999" :max="79.9999" :precision="4" :step="0.1" style="width: 130px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存终端参数', 'Save Terminal Params') }}</el-button>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (qgdw1376-server.json)', 'Default: protocolSim/qgdw1376-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('通信通道（支持 TCP 与本地维护串口）', 'Channel (TCP and Local Maintenance Serial)') }}</div>
        <div class="toolbar-group" style="margin-bottom: 10px">
          <span class="muted">{{ tr('通信方式', 'Mode') }}</span>
          <el-radio-group v-model="config.mode" :disabled="running" size="small"><el-radio-button value="tcp">TCP</el-radio-button><el-radio-button value="serial">{{ tr('串口', 'Serial') }}</el-radio-button></el-radio-group>
        </div>
        <el-form v-if="config.mode === 'tcp'" inline label-width="110px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
        </el-form>
        <SerialConfigBar v-else v-model="config" :disabled="running" show-timeout />
        <div style="margin-top: 8px"><el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button></div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
