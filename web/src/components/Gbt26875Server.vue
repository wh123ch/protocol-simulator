<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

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
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success('配置已保存') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try {
    const c = await pickOpenFile('选择 GB/T 26875.3 配置文件', '*.json')
    if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const c = await pickSaveFile('gbt26875-server.json', '*.json')
    if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') }
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() {
  try {
    await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置')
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
    <el-tab-pane label="消防报警与状态记录" name="alarms">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ config.transport === 'udp' ? 'UDP模式' : 'TCP连接' }}</div><div class="stat-val ok">{{ config.transport === 'udp' ? (running ? '监听中' : '未启动') : stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">告警/状态数</div><div class="stat-val warn">{{ stats.alarms }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="alarms" height="100%" border stripe empty-text="等待消防用传上报 (@@...##)...">
          <el-table-column prop="time" label="时间" width="95" class-name="mono" />
          <el-table-column prop="seq" label="流水号" width="76" class-name="mono" />
          <el-table-column prop="typeId" label="类型ID" width="76" align="center" class-name="mono" />
          <el-table-column prop="typeTxt" label="类型说明" width="210" />
          <el-table-column prop="peer" label="来源" width="140" class-name="mono" />
          <el-table-column prop="detail" label="应用数据 (HEX)" min-width="200" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (gbt26875-server.json)</span></div>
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
        <el-form inline label-width="105px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item label="本机地址(6B)"><el-input v-model="config.localAddr" maxlength="12" style="width: 145px" class="mono" placeholder="020000000000" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
