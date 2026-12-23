<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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
async function saveCfg() { try { const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }); if (r?.configPath) configPath.value = r.configPath; ElMessage.success('配置已保存并实时生效') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 CJ/T 188 配置文件', '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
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
    <el-tab-pane label="计量仪表状态" name="meter">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">累积流量 (BCD)</div><div class="stat-val ok mono">{{ config.flowValue }}</div></div>
        <div class="stat-card"><div class="stat-label">阀门状态</div><div class="stat-val" :class="config.valveOpen ? 'ok' : 'warn'">{{ config.valveOpen ? '开阀' : '关阀' }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">应答报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>
      <div class="section-card">
        <el-form inline label-width="110px">
          <el-form-item label="仪表类型">
            <el-select v-model="config.meterType" style="width: 170px">
              <el-option :value="0x10" label="0x10 冷水水表" />
              <el-option :value="0x11" label="0x11 热水水表" />
              <el-option :value="0x12" label="0x12 直饮水水表" />
              <el-option :value="0x13" label="0x13 中水水表" />
              <el-option :value="0x20" label="0x20 热量表(计热量)" />
              <el-option :value="0x21" label="0x21 热量表(计冷量)" />
              <el-option :value="0x30" label="0x30 燃气表" />
              <el-option :value="0x40" label="0x40 电度表" />
            </el-select>
          </el-form-item>
          <el-form-item label="表地址(14位BCD)"><el-input v-model="config.meterAddr" class="mono" style="width: 165px" /></el-form-item>
          <el-form-item label="累积流量(BCD)"><el-input v-model="config.flowValue" class="mono" style="width: 120px" /></el-form-item>
          <el-form-item label="阀门状态"><el-switch v-model="config.valveOpen" active-text="开阀" inactive-text="关阀" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">保存表计状态</el-button>
      </div>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (cjt188-server.json)</span></div>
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
