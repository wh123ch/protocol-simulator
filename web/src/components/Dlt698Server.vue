<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import SerialConfigBar from './SerialConfigBar.vue'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('objects')
const configPath = ref('')
const defaultConfigPath = ref('')
const stats = reactive({ activeConns: 0, objects: 0, totalRx: 0, totalTx: 0 })
const config = reactive({ mode: 'tcp', host: '0.0.0.0', port: 6980, transport: 'tcp', portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, sa: '000000000001', objects: [] })
function buildConfigPayload() { return { ...config, port: Number(config.port) || 6980, baudRate: Number(config.baudRate) || 9600, dataBits: Number(config.dataBits) || 8, objects: config.objects.map((o) => ({ ...o, value: Number(o.value) || 0 })) } }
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 DL/T 698.45 配置文件', 'Select DL/T 698.45 config file'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dlt698-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dlt698:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('面向对象属性表 (OAD)', 'OAD Object Attributes')" name="objects">
      <div class="toolbar">
        <div class="toolbar-group"><span class="muted">{{ tr('服务器地址 SA:', 'Server Addr SA:') }}</span><el-input v-model="config.sa" class="mono" style="width: 145px" /><el-button type="primary" @click="saveCfg">{{ tr('保存对象值', 'Save Values') }}</el-button></div>
        <span class="muted mono">{{ tr('模式=', 'Mode=') }}{{ config.mode === 'serial' ? tr('串口', 'Serial') : 'TCP' }} | {{ tr(`收=${stats.totalRx} 发=${stats.totalTx}`, `RX=${stats.totalRx} TX=${stats.totalTx}`) }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="config.objects" height="100%" border stripe>
          <el-table-column prop="oad" label="OAD" width="110" class-name="mono" />
          <el-table-column prop="name" :label="tr('对象名称', 'Object Name')" width="170" />
          <el-table-column :label="tr('当前值 (uint32)', 'Value (uint32)')" width="170"><template #default="{ row }"><el-input-number v-model="row.value" :min="0" controls-position="right" style="width: 140px" /></template></el-table-column>
          <el-table-column prop="unit" :label="tr('单位 / 缩放', 'Unit / Scale')" min-width="150" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dlt698-server.json)', 'Default: protocolSim/dlt698-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('通信通道（支持 TCP 与 RS-485 串口）', 'Channel (TCP and RS-485 Serial)') }}</div>
        <div class="toolbar-group" style="margin-bottom: 10px">
          <span class="muted">{{ tr('通信方式', 'Mode') }}</span>
          <el-radio-group v-model="config.mode" :disabled="running" size="small">
            <el-radio-button value="tcp">{{ tr('以太网 TCP', 'Ethernet TCP') }}</el-radio-button>
            <el-radio-button value="serial">{{ tr('RS-485 串口', 'RS-485 Serial') }}</el-radio-button>
          </el-radio-group>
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
