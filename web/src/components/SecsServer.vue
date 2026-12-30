<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('status')
const configPath = ref('')
const listenAddr = ref('')
const ceid = ref(100)
const alid = ref(500)
const alarmText = ref('High Temp Warning')
const stats = reactive({ selected: false, online: false, messages: 0, eventsSent: 0, alarmsSent: 0, lastHostCmd: '', lastTerminal: '' })
const config = reactive({ host: '0.0.0.0', port: 5000, sessionId: 1, mdln: 'PROTOSIM-EQP', softRev: '1.0.0', svids: [], ecids: [] })

function buildConfigPayload() { return { ...config, port: Number(config.port), sessionId: Number(config.sessionId), svids: config.svids.map((x) => ({ ...x, svid: Number(x.svid) })), ecids: config.ecids.map((x) => ({ ...x, ecid: Number(x.ecid) })) } }
defineExpose({ buildConfigPayload })
function applyCfg(c) { if (!c) return; Object.assign(config, c); config.svids = Array.isArray(c.svids) ? c.svids.map((x) => ({ ...x })) : []; config.ecids = Array.isArray(c.ecids) ? c.ecids.map((x) => ({ ...x })) : [] }

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.stats) Object.assign(stats, s.stats)
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 secs-gem-server.json', 'Saved secs-gem-server.json')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSendEvent() {
  try { await invoke('send_event', { ceid: Number(ceid.value) }); ElMessage.success(tr(`已上送 S6F11 CEID=${ceid.value}`, `Sent S6F11 CEID=${ceid.value}`)) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSendAlarm(set) {
  try { await invoke('send_alarm', { alid: Number(alid.value), text: alarmText.value, set }); ElMessage.success(tr(`已上送 S5F1 ALID=${alid.value}`, `Sent S5F1 ALID=${alid.value}`)) } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('设备状态与主动上报', 'Status & Reporting')" name="status">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('HSMS 状态', 'HSMS State') }}</div><div class="stat-val" :class="stats.selected ? 'ok' : ''">{{ stats.selected ? (stats.online ? 'ONLINE' : 'SELECTED') : 'WAIT' }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('数据消息', 'Data Msgs') }}</div><div class="stat-val">{{ stats.messages }}</div></div>
        <div class="stat-card"><div class="stat-label">S6F11 / S5F1</div><div class="stat-val">{{ stats.eventsSent }} / {{ stats.alarmsSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('最近主机指令', 'Last Host Cmd') }}</div><div class="stat-val mono">{{ stats.lastHostCmd || '-' }}</div></div>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('设备端主动推送事件 / 报警', 'Send Equipment Event / Alarm') }}</div>
        <el-form size="small" :inline="true">
          <el-form-item label="CEID"><el-input-number v-model="ceid" :min="1" style="width:100px" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!stats.selected" @click="onSendEvent">{{ tr('发送 S6F11 事件', 'Send S6F11 Event') }}</el-button></el-form-item>
          <el-form-item label="ALID"><el-input-number v-model="alid" :min="1" style="width:95px" /></el-form-item>
          <el-form-item><el-input v-model="alarmText" style="width:150px" /></el-form-item>
          <el-form-item>
            <el-button type="danger" :disabled="!stats.selected" @click="onSendAlarm(true)">{{ tr('报警置位', 'Set Alarm') }}</el-button>
            <el-button :disabled="!stats.selected" @click="onSendAlarm(false)">{{ tr('报警清除', 'Clear Alarm') }}</el-button>
          </el-form-item>
        </el-form>
        <div v-if="stats.lastTerminal" class="muted" style="margin-top:6px">{{ tr('最近 S10F3 终端消息：', 'Last S10F3 Terminal Msg: ') }}{{ stats.lastTerminal }}</div>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置与 SVID', 'Config & SVIDs')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'secs-gem-server.json' }}</span></span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="config.svids.push({ svid: 1010, name: 'NewSV', units: '', type: 'U4', value: '0' })">{{ tr('新增 SVID', 'Add SVID') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="105px">
          <el-form-item :label="tr('监听地址', 'Listen Addr')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="SessionID"><el-input-number v-model="config.sessionId" :min="0" :max="65535" style="width:95px" /></el-form-item>
          <el-form-item label="MDLN"><el-input v-model="config.mdln" style="width:140px" class="mono" /></el-form-item>
          <el-form-item label="SOFTREV"><el-input v-model="config.softRev" style="width:100px" class="mono" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.svids" border stripe size="small" max-height="230">
        <el-table-column label="SVID" width="90"><template #default="{ row }"><el-input-number v-model="row.svid" :min="1" size="small" controls-position="right" style="width:72px" /></template></el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="140"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column :label="tr('类型', 'Type')" width="75"><template #default="{ row }"><el-select v-model="row.type" size="small"><el-option value="U4" label="U4" /><el-option value="F4" label="F4" /><el-option value="A" label="A" /><el-option value="BOOL" label="BOOL" /></el-select></template></el-table-column>
        <el-table-column :label="tr('值', 'Value')" min-width="120"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Action')" width="66"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.svids.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
