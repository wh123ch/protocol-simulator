<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('terminals')
const configPath = ref('')
const defaultConfigPath = ref('')
const terminals = ref([])
const stats = reactive({ activeConns: 0, totalRx: 0, totalTx: 0, terminals: 0 })
const config = reactive({ host: '0.0.0.0', port: 7600, transport: 'tcp', authTokenPrefix: 'AUTH-', defaultParams: {} })

function defaultParamRows() {
  return Object.entries(config.defaultParams || {}).map(([id, val]) => ({ id, val }))
}

function buildConfigPayload() {
  return { ...config, port: Number(config.port) || 7600 }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) Object.assign(config, snap.config)
    configPath.value = snap.configPath || ''
    defaultConfigPath.value = snap.defaultConfigPath || ''
    if (Array.isArray(snap.terminals)) terminals.value = snap.terminals
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}
async function saveCfg() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr('配置已保存', 'Config saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try {
    await invoke('load_config_file', { path: configPath.value.trim() })
    await loadSnapshot(true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const chosen = await pickOpenFile(tr('选择 JT/T 808 配置文件', 'Select JT/T 808 Config File'), '*.json')
    if (!chosen) return
    await invoke('load_config_file', { path: chosen })
    await loadSnapshot(true)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try {
    const chosen = await pickSaveFile('jtt808-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', { path: chosen, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr('配置已另存', 'Config saved as'))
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
  unsubs.push(onEvent('jtt808:data', (p) => {
    if (Array.isArray(p?.terminals)) terminals.value = p.terminals
    if (p?.stats) Object.assign(stats, p.stats)
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('在线车载终端', 'Online Terminals')" name="terminals">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('注册终端', 'Registered') }}</div><div class="stat-val">{{ stats.terminals }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="terminals" height="100%" border stripe :empty-text="tr('等待终端注册/上报...', 'Waiting for terminal registration/reports...')">
          <el-table-column prop="phone" :label="tr('终端手机号', 'Terminal Phone')" width="150" class-name="mono" />
          <el-table-column prop="version" :label="tr('版本', 'Ver')" width="70" align="center" />
          <el-table-column prop="plate" :label="tr('车牌号', 'Plate')" width="110" />
          <el-table-column :label="tr('鉴权', 'Auth')" width="96" align="center">
            <template #default="{ row }"><el-tag :type="row.authed ? 'success' : 'info'" size="small">{{ row.authed ? tr('已鉴权', 'Authed') : tr('未鉴权', 'Unauthed') }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="lat" :label="tr('纬度', 'Latitude')" width="105" class-name="mono" />
          <el-table-column prop="lon" :label="tr('经度', 'Longitude')" width="105" class-name="mono" />
          <el-table-column prop="alt" :label="tr('高程(m)', 'Alt (m)')" width="84" class-name="mono" />
          <el-table-column prop="speed" :label="tr('速度(km/h)', 'Speed (km/h)')" width="114" class-name="mono" />
          <el-table-column prop="locTime" :label="tr('定位时间', 'Fix Time')" width="150" class-name="mono" />
          <el-table-column prop="heartbeats" :label="tr('心跳', 'HB')" width="70" align="right" class-name="mono" />
          <el-table-column prop="locReports" :label="tr('位置数', 'Fixes')" width="76" align="right" class-name="mono" />
          <el-table-column prop="lastSeen" :label="tr('最后活跃', 'Last Seen')" width="98" class-name="mono" />
          <el-table-column prop="authToken" :label="tr('鉴权码', 'Auth Token')" min-width="140" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (jtt808-server.json)', 'Default: protocolSim/jtt808-server.json beside app binary') }}</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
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
        <el-form inline label-width="124px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 150px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item :label="tr('鉴权码前缀', 'Auth Token Prefix')"><el-input v-model="config.authTokenPrefix" style="width: 140px" class="mono" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
      <div class="section-card">
        <div class="section-title"><span>{{ tr('默认终端参数 (只读展示)', 'Default Terminal Params (Read-Only)') }}</span><span class="muted" style="font-weight: 400">{{ tr('当前仅在配置文件中维护，服务端暂不主动下发 0x8103/0x8104', 'Maintained in config file only; server does not proactively send 0x8103/0x8104 yet') }}</span></div>
        <el-table :data="defaultParamRows()" border stripe size="small" :empty-text="tr('无默认参数', 'No default params')">
          <el-table-column prop="id" :label="tr('参数 ID', 'Param ID')" width="140" class-name="mono" />
          <el-table-column prop="val" :label="tr('默认值', 'Default Value')" min-width="160" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
