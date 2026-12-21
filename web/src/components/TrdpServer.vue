<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('comids')
const configPath = ref('')
const pdAddr = ref('')
const mdAddr = ref('')
const comIds = ref([])
const mdLog = ref([])
const stats = reactive({ comIds: 0, pdPackets: 0, pdPublish: 0, mdPackets: 0, confirms: 0, sdtErrors: 0, fcsErrors: 0 })
const config = reactive({ host: '0.0.0.0', transport: 'both', pdPort: 17224, mdPort: 17225, etbTopoCnt: 1, opTrnTopoCnt: 1, strictTopoCheck: false, mdRequireConfirm: true, confirmTimeoutMs: 2000, sourceUri: 'svc.protosim.train', multicastGroups: [], cstUuidHex: '', comIds: [] })

function buildConfigPayload() {
  return {
    ...config,
    pdPort: Number(config.pdPort), mdPort: Number(config.mdPort),
    etbTopoCnt: Number(config.etbTopoCnt), opTrnTopoCnt: Number(config.opTrnTopoCnt),
    comIds: config.comIds.map((c) => ({ ...c, comId: Number(c.comId), replyComId: Number(c.replyComId || 0) })),
  }
}
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.comIds = Array.isArray(c.comIds) ? c.comIds.map((x) => ({ ...x })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  pdAddr.value = s.pdAddr || ''
  mdAddr.value = s.mdAddr || ''
  comIds.value = Array.isArray(s.comIds) ? s.comIds : []
  mdLog.value = Array.isArray(s.mdLog) ? s.mdLog : []
  if (s.stats) Object.assign(stats, s.stats)
}
async function onUpdate(row) {
  try { comIds.value = await invoke('update_comid', { comId: row.comId, dataHex: row.dataHex, text: row.text }); ElMessage.success(`ComID ${row.comId} 已更新`) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success('已保存 trdp-server.json') } catch (e) { ElMessage.error(formatError(e)) }
}
function addComID() { config.comIds.push({ comId: 3000, name: 'New ComID', kind: 'PD', replyComId: 3000, dataHex: '01 02 03 04', text: '' }) }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('trdp:comids', (l) => { if (Array.isArray(l)) comIds.value = l }))
  unsubs.push(onEvent('trdp:mdlog', (l) => { if (Array.isArray(l)) mdLog.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="ComID 数据与 MD 日志" name="comids">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">ComID 数</div><div class="stat-val ok">{{ comIds.length }}</div></div>
        <div class="stat-card"><div class="stat-label">PD 收 / 自动发</div><div class="stat-val">{{ stats.pdPackets }} / {{ stats.pdPublish }}</div></div>
        <div class="stat-card"><div class="stat-label">MD / Mc确认</div><div class="stat-val ok">{{ stats.mdPackets }} / {{ stats.confirms }}</div></div>
        <div class="stat-card"><div class="stat-label">FCS / SDTv2 错</div><div class="stat-val" :class="(stats.fcsErrors || stats.sdtErrors) ? 'err' : ''">{{ stats.fcsErrors }} / {{ stats.sdtErrors }}</div></div>
      </div>
      <div class="toolbar"><span class="muted mono">PD UDP: {{ pdAddr || config.pdPort }} | MD UDP+TCP: {{ mdAddr || config.mdPort }}</span><el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button></div>
      <el-table :data="comIds" border stripe size="small" max-height="210">
        <el-table-column prop="comId" label="ComID" width="80" class-name="mono" />
        <el-table-column prop="kind" label="类型" width="55" align="center" />
        <el-table-column prop="name" label="名称" width="160" />
        <el-table-column label="PD Hex" min-width="150"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="MD Text" min-width="160"><template #default="{ row }"><el-input v-model="row.text" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="58"><template #default="{ row }"><el-button size="small" type="primary" link @click="onUpdate(row)">应用</el-button></template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top: 8px">收到 MD 报文 ({{ mdLog.length }})</div>
      <el-table :data="mdLog" border stripe size="small" max-height="170" empty-text="暂无 MD 报文">
        <el-table-column prop="time" label="时间" width="95" class-name="mono" />
        <el-table-column prop="transport" label="传输" width="55" align="center" />
        <el-table-column prop="msgType" label="Type" width="55" align="center" class-name="mono" />
        <el-table-column prop="comId" label="ComID" width="70" class-name="mono" />
        <el-table-column prop="sessionId" label="Session" width="90" class-name="mono" />
        <el-table-column label="Mc确认" width="65" align="center"><template #default="{ row }">{{ row.confirmed ? '✓' : '-' }}</template></el-table-column>
        <el-table-column prop="text" label="载荷" min-width="160" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar"><span class="muted">配置：<span class="mono">{{ configPath || 'trdp-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addComID">新增 ComID</el-button><el-button size="small" type="primary" @click="onSave">保存配置</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="105px">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 120px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select v-model="config.transport" style="width: 132px"><el-option value="both" label="TCP + UDP" /><el-option value="udp" label="UDP" /><el-option value="tcp" label="TCP (仅MD)" /></el-select></el-form-item>
          <el-form-item label="PD UDP 端口"><el-input-number v-model="config.pdPort" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="MD UDP/TCP"><el-input-number v-model="config.mdPort" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="SourceURI"><el-input v-model="config.sourceUri" style="width: 170px" class="mono" /></el-form-item>
          <el-form-item label="严格拓扑校验"><el-switch v-model="config.strictTopoCheck" /></el-form-item>
          <el-form-item label="Mr回复Mq需确认"><el-switch v-model="config.mdRequireConfirm" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.comIds" border stripe size="small" max-height="240">
        <el-table-column label="ComID" width="90"><template #default="{ row }"><el-input-number v-model="row.comId" :min="1" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
        <el-table-column label="类型" width="75"><template #default="{ row }"><el-select v-model="row.kind" size="small"><el-option value="PD" label="PD" /><el-option value="MD" label="MD" /></el-select></template></el-table-column>
        <el-table-column label="名称" width="150"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="PD Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="MD Text" min-width="140"><template #default="{ row }"><el-input v-model="row.text" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="操作" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.comIds.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
