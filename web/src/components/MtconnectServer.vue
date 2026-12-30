<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('items')
const configPath = ref('')
const listenAddr = ref('')
const stats = reactive({ probeHits: 0, currentHits: 0, sampleHits: 0, assetHits: 0, lastSeq: 0, historyCount: 0 })
const config = reactive({ host: '0.0.0.0', port: 5000, deviceId: 'cnc-01', deviceName: 'ProtoSim-VMC-850', uuid: '00000000-0000-4000-8000-000000000001', items: [] })

function buildConfigPayload() { return { ...config, port: Number(config.port), items: config.items.map((x) => ({ ...x })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.items = Array.isArray(c.items) ? c.items.map((x) => ({ ...x })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.stats) Object.assign(stats, s.stats)
}
async function onUpdate(row) { try { await invoke('update_item', { id: row.id, value: row.value }); ElMessage.success(tr(`${row.name} 已更新`, `${row.name} updated`)) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 mtconnect-server.json', 'Saved mtconnect-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mtc:items', (l) => { if (Array.isArray(l)) config.items = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="CNC DataItems" name="items">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">/probe</div><div class="stat-val">{{ stats.probeHits }}</div></div>
        <div class="stat-card"><div class="stat-label">/current</div><div class="stat-val ok">{{ stats.currentHits }}</div></div>
        <div class="stat-card"><div class="stat-label">/sample / /assets</div><div class="stat-val">{{ stats.sampleHits }} / {{ stats.assetHits }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('序列号 / 缓冲', 'Seq / Buffer') }}</div><div class="stat-val">{{ stats.lastSeq }} / {{ stats.historyCount }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">HTTP: {{ listenAddr || config.port }} | Device: {{ config.deviceName }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <el-table :data="config.items" border stripe size="small" max-height="260">
        <el-table-column prop="id" label="ID" width="80" class-name="mono" />
        <el-table-column prop="name" :label="tr('名称', 'Name')" width="125" />
        <el-table-column prop="category" :label="tr('分类', 'Category')" width="92" />
        <el-table-column prop="type" :label="tr('类型', 'Type')" width="140" class-name="mono" />
        <el-table-column :label="tr('值', 'Value')" min-width="120"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="68"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdate(row)">{{ tr('应用', 'Apply') }}</el-button></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'mtconnect-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="config.items.push({ id: 'item_' + config.items.length, name: 'new_item', category: 'SAMPLE', type: 'POSITION', value: '0' })">{{ tr('新增项', 'Add Item') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="105px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('HTTP 端口', 'HTTP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('设备 ID', 'Device ID')"><el-input v-model="config.deviceId" style="width:110px" /></el-form-item>
          <el-form-item :label="tr('设备名称', 'Device Name')"><el-input v-model="config.deviceName" style="width:160px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
