<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('objects')
const configPath = ref('')
const listenAddr = ref('')
const objects = ref([])
const stats = reactive({ clients: 0, assocOk: 0, getCount: 0, setCount: 0, actCount: 0, errCount: 0 })
const config = reactive({ host: '0.0.0.0', port: 4059, password: '', serverWPort: 1, maxPduSize: 1024, objects: [] })

function buildConfigPayload() { return { ...config, port: Number(config.port), serverWPort: Number(config.serverWPort), maxPduSize: Number(config.maxPduSize), objects: config.objects.map((o) => ({ ...o, classId: Number(o.classId) })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.objects = Array.isArray(c.objects) ? c.objects.map((x) => ({ ...x, value: { ...(x.value || {}) } })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  objects.value = Array.isArray(s.objects) ? s.objects : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onUpdate(row) {
  try { objects.value = await invoke('update_object', { obis: row.obis, value: row.value }); ElMessage.success(tr(`${row.obis} 已更新`, `${row.obis} updated`)) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 dlms-cosem-server.json', 'Saved dlms-cosem-server.json')) } catch (e) { ElMessage.error(formatError(e)) }
}
function addObj() { config.objects.push({ classId: 3, obis: '1.0.99.0.0.255', name: 'New_Reg', description: '', value: { type: 'float32', val: '0' }, unit: '', writable: true }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dlms:objects', (l) => { if (Array.isArray(l)) objects.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('COSEM OBIS 对象表', 'COSEM OBIS Objects')" name="objects">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('连接 / 关联', 'Conns / Assoc') }}</div><div class="stat-val ok">{{ stats.clients }} / {{ stats.assocOk }}</div></div>
        <div class="stat-card"><div class="stat-label">GET</div><div class="stat-val">{{ stats.getCount }}</div></div>
        <div class="stat-card"><div class="stat-label">SET / ACTION</div><div class="stat-val">{{ stats.setCount }} / {{ stats.actCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误', 'Errors') }}</div><div class="stat-val" :class="stats.errCount ? 'err' : ''">{{ stats.errCount }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">TCP: {{ listenAddr || config.port }} | WPort: {{ config.serverWPort }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button></div>
      <el-table :data="objects" border stripe size="small" max-height="290">
        <el-table-column prop="classId" label="Class" width="60" align="center" class-name="mono" />
        <el-table-column prop="obis" label="OBIS" width="130" class-name="mono" />
        <el-table-column prop="name" :label="tr('名称', 'Name')" width="140" />
        <el-table-column :label="tr('类型', 'Type')" width="75"><template #default="{ row }">{{ row.value?.type }}</template></el-table-column>
        <el-table-column :label="tr('值', 'Value')" min-width="140"><template #default="{ row }"><el-input v-if="row.value" v-model="row.value.val" size="small" class="mono" /></template></el-table-column>
        <el-table-column prop="unit" :label="tr('单位', 'Unit')" width="60" />
        <el-table-column :label="tr('操作', 'Action')" width="68"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdate(row)">{{ tr('应用', 'Apply') }}</el-button></template></el-table-column>
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'dlms-cosem-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addObj">{{ tr('新增 OBIS', 'Add OBIS') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="115px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item :label="tr('LLS 密码', 'LLS Password')"><el-input v-model="config.password" style="width:130px" :placeholder="tr('空则免密', 'Optional')" /></el-form-item>
          <el-form-item label="ServerWPort"><el-input-number v-model="config.serverWPort" :min="1" :max="65535" style="width:95px" /></el-form-item>
          <el-form-item label="MaxPDU"><el-input-number v-model="config.maxPduSize" :min="128" :max="65535" style="width:95px" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.objects" border stripe size="small" max-height="240">
        <el-table-column label="Class" width="75"><template #default="{ row }"><el-input-number v-model="row.classId" :min="1" size="small" controls-position="right" style="width:60px" /></template></el-table-column>
        <el-table-column label="OBIS" width="135"><template #default="{ row }"><el-input v-model="row.obis" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="130"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column :label="tr('初值', 'Initial')" width="110"><template #default="{ row }"><el-input v-if="row.value" v-model="row.value.val" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('可写', 'Writable')" width="78" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="66"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.objects.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
