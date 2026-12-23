<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('points')
const configPath = ref('')
const defaultConfigPath = ref('')
const stats = reactive({ totalRx: 0, totalTx: 0, points: 0 })
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterAddr: '000000000001', points: [] })
function buildConfigPayload() { return { ...config, baudRate: Number(config.baudRate) || 2400, dataBits: Number(config.dataBits) || 8, points: config.points.map((p) => ({ ...p })) } }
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
async function browseCfg() { try { const c = await pickOpenFile('选择 DL/T 645 配置文件', '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dlt645-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dlt645:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="电表数据标识点表 (DI)" name="points">
      <div class="toolbar">
        <div class="toolbar-group"><span class="muted">当前表地址(12位BCD):</span><el-input v-model="config.meterAddr" class="mono" style="width: 145px" /><el-button type="primary" @click="saveCfg">保存表值</el-button></div>
        <span class="muted mono">收={{ stats.totalRx }} 发={{ stats.totalTx }} | 默认 2400 8E1</span>
      </div>
      <div class="table-scroll">
        <el-table :data="config.points" height="100%" border stripe>
          <el-table-column prop="di" label="DI (高→低)" width="115" class-name="mono" />
          <el-table-column prop="name" label="数据项名称" width="170" />
          <el-table-column label="当前值 (BCD)" width="170"><template #default="{ row }"><el-input v-model="row.value" class="mono" /></template></el-table-column>
          <el-table-column prop="unit" label="单位 / 精度" min-width="140" class-name="mono" />
          <el-table-column prop="bytes" label="字节数" width="80" align="center" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (dlt645-server.json)</span></div>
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
        <div class="section-title">串口参数（纯串口，默认 2400 8E1）</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
