<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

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
    ElMessage.success('配置已保存')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() {
  try {
    await invoke('load_config_file', { path: configPath.value.trim() })
    await loadSnapshot(true)
    ElMessage.success('已重新加载配置')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function browseCfg() {
  try {
    const chosen = await pickOpenFile('选择 JT/T 808 配置文件', '*.json')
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
    ElMessage.success('配置已另存')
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
    <el-tab-pane label="在线车载终端" name="terminals">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card"><div class="stat-label">活跃连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">注册终端</div><div class="stat-val">{{ stats.terminals }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="table-scroll">
        <el-table :data="terminals" height="100%" border stripe empty-text="等待终端注册/上报...">
          <el-table-column prop="phone" label="终端手机号" width="150" class-name="mono" />
          <el-table-column prop="version" label="版本" width="70" align="center" />
          <el-table-column prop="plate" label="车牌号" width="110" />
          <el-table-column label="鉴权" width="70" align="center">
            <template #default="{ row }"><el-tag :type="row.authed ? 'success' : 'info'" size="small">{{ row.authed ? '已鉴权' : '未鉴权' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="lat" label="纬度" width="105" class-name="mono" />
          <el-table-column prop="lon" label="经度" width="105" class-name="mono" />
          <el-table-column prop="alt" label="高程(m)" width="80" class-name="mono" />
          <el-table-column prop="speed" label="速度(km/h)" width="100" class-name="mono" />
          <el-table-column prop="locTime" label="定位时间" width="150" class-name="mono" />
          <el-table-column prop="heartbeats" label="心跳" width="70" align="right" class-name="mono" />
          <el-table-column prop="locReports" label="位置数" width="76" align="right" class-name="mono" />
          <el-table-column prop="lastSeen" label="最后活跃" width="90" class-name="mono" />
          <el-table-column prop="authToken" label="鉴权码" min-width="140" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>配置文件</span>
          <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (jtt808-server.json)</span>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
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
            <el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 115px" /></el-form-item>
          <el-form-item label="鉴权码前缀"><el-input v-model="config.authTokenPrefix" style="width: 140px" class="mono" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
      <div class="section-card">
        <div class="section-title"><span>默认终端参数 (只读展示)</span><span class="muted" style="font-weight: 400">当前仅在配置文件中维护，服务端暂不主动下发 0x8103/0x8104</span></div>
        <el-table :data="defaultParamRows()" border stripe size="small" empty-text="无默认参数">
          <el-table-column prop="id" label="参数 ID" width="140" class-name="mono" />
          <el-table-column prop="val" label="默认值" min-width="160" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
