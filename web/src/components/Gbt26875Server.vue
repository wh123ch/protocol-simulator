<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('alarms')
const configPath = ref('')
const defaultConfigPath = ref('')
const alarms = ref([])
const stats = reactive({ activeConns: 0, alarms: 0, totalRx: 0, totalTx: 0 })
const config = reactive({ host: '0.0.0.0', port: 7799, transport: 'tcp', localAddr: '020000000000' })
function buildConfigPayload() { return { ...config, port: Number(config.port) || 7799 } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) Object.assign(config, s.config)
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    if (Array.isArray(s?.alarms)) alarms.value = s.alarms
    if (s?.stats) Object.assign(stats, s.stats)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success(tr('配置已保存', 'Config saved')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 GB/T 26875.3 配置文件', 'Select GB/T 26875.3 Config File'), '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('gbt26875-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved config file as')) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Reset to default config'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('gbt26875:data', (p) => { if (Array.isArray(p?.alarms)) alarms.value = p.alarms; if (p?.stats) Object.assign(stats, p.stats) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('消防报警与状态记录', 'Fire Alarms & Status')" name="alarms">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ config.transport === 'udp' ? tr('UDP模式', 'UDP Mode') : tr('TCP连接', 'TCP Conns') }}</div><div class="stat-val ok">{{ config.transport === 'udp' ? (running ? tr('监听中', 'Listening') : tr('未启动', 'Stopped')) : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('告警/状态数', 'Alarms/States') }}</div><div class="stat-val warn">{{ stats.alarms }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="alarms" height="100%" border stripe :empty-text="tr('等待消防用传上报 (@@...##)...', 'Waiting for fire transmitter reports (@@...##)...')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column prop="seq" :label="tr('流水号', 'Seq')" width="76" class-name="mono" />
          <el-table-column prop="typeId" :label="tr('类型ID', 'Type ID')" width="78" align="center" class-name="mono" />
          <el-table-column prop="typeTxt" :label="tr('类型说明', 'Type Desc')" width="210" />
          <el-table-column prop="peer" :label="tr('来源', 'Peer')" width="140" class-name="mono" />
          <el-table-column prop="detail" :label="tr('应用数据 (HEX)', 'Payload (HEX)')" min-width="200" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (gbt26875-server.json)', 'Default: protocolSim/gbt26875-server.json beside app binary') }}</span></div>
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
        <el-form inline label-width="128px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('本机地址(6B)', 'Local Addr (6B)')"><el-input v-model="config.localAddr" maxlength="12" style="width: 145px" class="mono" placeholder="020000000000" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
