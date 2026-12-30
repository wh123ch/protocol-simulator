<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('metrics')
const configPath = ref('')
const listenAddr = ref('')
const stats = reactive({ clients: 0, birthsSent: 0, dataSent: 0, rebirths: 0, bdSeq: 0 })
const config = reactive({ host: '0.0.0.0', port: 1883, groupId: 'FactoryA', edgeNodeId: 'EdgeNode1', deviceId: 'PLC_Line1', metrics: [] })

function buildConfigPayload() { return { ...config, port: Number(config.port), metrics: config.metrics.map((m) => ({ ...m, dataType: Number(m.dataType), alias: Number(m.alias || 0) })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.metrics = Array.isArray(c.metrics) ? c.metrics.map((x) => ({ ...x })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.stats) Object.assign(stats, s.stats)
}
async function onBirth() { try { await invoke('publish_birth'); ElMessage.success(tr('已发布 NBIRTH / DBIRTH', 'Published NBIRTH / DBIRTH')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onData() { try { await invoke('publish_data', buildConfigPayload().metrics); ElMessage.success(tr('已发布 DDATA', 'Published DDATA')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 sparkplug-b-server.json', 'Saved sparkplug-b-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('边缘节点与指标', 'Edge Node & Metrics')" name="metrics">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('连接主机数', 'Host Clients') }}</div><div class="stat-val ok">{{ stats.clients }}</div></div>
        <div class="stat-card"><div class="stat-label">BIRTH / bdSeq</div><div class="stat-val">{{ stats.birthsSent }} / {{ stats.bdSeq }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('DDATA 推送', 'DDATA Sent') }}</div><div class="stat-val">{{ stats.dataSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('Rebirth 次数', 'Rebirths') }}</div><div class="stat-val">{{ stats.rebirths }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">{{ listenAddr || config.port }} | spBv1.0/{{ config.groupId }}/{{ config.edgeNodeId }}/{{ config.deviceId }}</span>
        <div class="toolbar-group">
          <el-button size="small" :disabled="!running" @click="onBirth">{{ tr('发布 NBIRTH/DBIRTH', 'Publish NBIRTH/DBIRTH') }}</el-button>
          <el-button size="small" type="primary" :disabled="!running" @click="onData">{{ tr('发布 DDATA', 'Publish DDATA') }}</el-button>
        </div>
      </div>
      <el-table :data="config.metrics" border stripe size="small" max-height="250">
        <el-table-column :label="tr('指标名', 'Metric Name')" width="140"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column :label="tr('类型', 'Type')" width="105"><template #default="{ row }"><el-select v-model="row.dataType" size="small"><el-option :value="3" label="Int32" /><el-option :value="7" label="UInt32" /><el-option :value="9" label="Float" /><el-option :value="10" label="Double" /><el-option :value="11" label="Boolean" /><el-option :value="12" label="String" /></el-select></template></el-table-column>
        <el-table-column :label="tr('值', 'Value')" min-width="140"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="66"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.metrics.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'sparkplug-b-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="config.metrics.push({ name: 'NewMetric', dataType: 9, value: '0' })">{{ tr('新增指标', 'Add Metric') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="110px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('MQTT 端口', 'MQTT Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="GroupID"><el-input v-model="config.groupId" style="width:130px" /></el-form-item>
          <el-form-item label="EdgeNodeID"><el-input v-model="config.edgeNodeId" style="width:130px" /></el-form-item>
          <el-form-item label="DeviceID"><el-input v-model="config.deviceId" style="width:130px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
