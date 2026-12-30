<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('meter')
const configPath = ref('')
const defaultConfigPath = ref('')
const stats = reactive({ totalRx: 0, totalTx: 0 })
const config = reactive({ portName: '', baudRate: 2400, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, meterType: 0x10, meterAddr: '00000000000001', flowValue: '00012345', valveOpen: true })
function buildConfigPayload() { return { ...config, baudRate: Number(config.baudRate) || 2400, dataBits: Number(config.dataBits) || 8, meterType: Number(config.meterType) || 0x10 } }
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
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 CJ/T 188 配置文件', 'Select CJ/T 188 Config File'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('cjt188-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('cjt188:data', (p) => { if (p?.stats) Object.assign(stats, p.stats) }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('计量仪表状态', 'Meter Status')" name="meter">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ tr('累积流量 (BCD)', 'Total Flow (BCD)') }}</div><div class="stat-val ok mono">{{ config.flowValue }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('阀门状态', 'Valve Status') }}</div><div class="stat-val" :class="config.valveOpen ? 'ok' : 'warn'">{{ config.valveOpen ? tr('开阀', 'Open') : tr('关阀', 'Closed') }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('应答报文', 'TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="156px">
          <el-form-item :label="tr('仪表类型', 'Meter Type')">
            <el-select v-model="config.meterType" style="width: 225px">
              <el-option :value="0x10" :label="tr('0x10 冷水水表', '0x10 Cold Water Meter')" />
              <el-option :value="0x11" :label="tr('0x11 热水水表', '0x11 Hot Water Meter')" />
              <el-option :value="0x12" :label="tr('0x12 直饮水水表', '0x12 Drinking Water Meter')" />
              <el-option :value="0x13" :label="tr('0x13 中水水表', '0x13 Reclaimed Water Meter')" />
              <el-option :value="0x20" :label="tr('0x20 热量表(计热量)', '0x20 Heat Meter (Heating)')" />
              <el-option :value="0x21" :label="tr('0x21 热量表(计冷量)', '0x21 Heat Meter (Cooling)')" />
              <el-option :value="0x30" :label="tr('0x30 燃气表', '0x30 Gas Meter')" />
              <el-option :value="0x40" :label="tr('0x40 电度表', '0x40 Electricity Meter')" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('表地址(14位BCD)', 'Address (14-digit BCD)')"><el-input v-model="config.meterAddr" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item :label="tr('累积流量(BCD)', 'Total Flow (BCD)')"><el-input v-model="config.flowValue" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item :label="tr('阀门状态', 'Valve Status')"><el-switch v-model="config.valveOpen" :active-text="tr('开阀', 'Open')" :inactive-text="tr('关阀', 'Closed')" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存表计状态', 'Save Meter State') }}</el-button>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (cjt188-server.json)', 'Default: protocolSim/cjt188-server.json beside app binary') }}</span></div>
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
        <div class="section-title">{{ tr('串口参数（纯串口，默认 2400 8E1）', 'Serial Parameters (Serial only, default 2400 8E1)') }}</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
