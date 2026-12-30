<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('dpm')
const config = reactive({ portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, masterAddr: 2, slaveAddr: 3, identNumber: 0x0515, cfgHex: '31', wdFact1: 10, wdFact2: 10 })
const status = reactive({ state: 'stopped', connected: false, portName: '', dpmState: 'INIT', lastError: '' })
const outputHex = ref('AA BB')
const lastRes = ref(null)
const gsdText = ref(`#Profibus_DP\nVendor_Name = "ProtoSim"\nModel_Name = "PS-IO8"\nIdent_Number = 0x0515\nMax_Input_Len = 32\nMax_Output_Len = 32\nDPV1_Slave = 1\nModule = "2B InOut" 0x31\nEndModule`)
const gsdRes = ref(null)
const polls = ref([])

function buildConfigPayload() {
  return { ...config, baudRate: Number(config.baudRate) || 9600, dataBits: Number(config.dataBits) || 8, masterAddr: Number(config.masterAddr), slaveAddr: Number(config.slaveAddr), identNumber: Number(config.identNumber), wdFact1: Number(config.wdFact1), wdFact2: Number(config.wdFact2) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function act(cmd, params = {}) {
  try { lastRes.value = await invoke(cmd, params) }
  catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `pb-${Date.now()}`, enabled: true, outputHex: '00 00', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() {
  polls.value = await invoke('set_polls', polls.value.map((p) => ({ ...p, intervalMs: Number(p.intervalMs) || 1000 })))
  ElMessage.success(tr('已应用轮询配置', 'Poll config applied'))
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('pb:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('pb:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin-bottom: 6px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 6px">
        <span class="muted">{{ tr('主站', 'Master') }}</span><el-input-number v-model="config.masterAddr" :disabled="running" :min="0" :max="125" size="small" style="width: 68px" controls-position="right" />
        <span class="muted">{{ tr('从站', 'Slave') }}</span><el-input-number v-model="config.slaveAddr" :disabled="running" :min="0" :max="125" size="small" style="width: 68px" controls-position="right" />
        <span class="muted">Ident</span><el-input-number v-model="config.identNumber" :disabled="running" :min="0" :max="65535" size="small" style="width: 85px" controls-position="right" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? `${tr('已打开', 'Opened')} ${status.portName} | DPM1=${status.dpmState}` : tr('未打开串口', 'Serial closed') }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('DPM1 建链与数据交换', 'DPM1 Link & Data Exchange')" name="dpm">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <el-button size="small" type="primary" @click="act('bring_up')">{{ tr('一键建链 (INIT→DX)', 'Bring Up (INIT→DX)') }}</el-button>
            <el-button size="small" @click="act('fdl_stat')">1. FDL_Stat</el-button>
            <el-button size="small" @click="act('slave_diag')">2. Slave_Diag</el-button>
            <el-button size="small" @click="act('set_prm')">3. Set_Prm</el-button>
            <el-button size="small" @click="act('chk_cfg', { cfgHex: config.cfgHex })">4. Chk_Cfg</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">Chk_Cfg Hex</span><el-input v-model="config.cfgHex" size="small" style="width: 110px" class="mono" />
            <span class="muted">Output Hex</span><el-input v-model="outputHex" size="small" style="width: 130px" class="mono" />
            <el-button size="small" type="success" @click="act('data_exchange', { outputHex })">Data_Exchange</el-button>
            <el-button size="small" @click="act('global_control', { cmd: 0x08, grp: 0 })">Freeze</el-button>
            <el-button size="small" @click="act('global_control', { cmd: 0x04, grp: 0 })">Unfreeze</el-button>
            <el-button size="small" @click="act('global_control', { cmd: 0x20, grp: 0 })">Sync</el-button>
            <el-button size="small" @click="act('global_control', { cmd: 0x02, grp: 0 })">Clear</el-button>
          </div>
          <div v-if="lastRes" class="hex-box" style="white-space: pre-wrap; max-height: 170px; overflow: auto">{{ JSON.stringify(lastRes, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('GSD 导入解析', 'GSD Import & Parse')" name="gsd">
        <div class="section-card">
          <div class="section-title">{{ tr('粘贴 GSD 文本', 'Paste GSD Text') }} <el-button size="small" type="primary" @click="invoke('parse_gsd', { text: gsdText }).then((r) => gsdRes = r)">{{ tr('解析', 'Parse') }}</el-button></div>
          <el-input v-model="gsdText" type="textarea" :rows="6" class="mono" />
          <div v-if="gsdRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(gsdRes, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('配置点应用后生效；轮询仅更新最新值列', 'Click Apply to activate; polling updates only the latest value column') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="Output Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.outputHex" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 84px" /></template></el-table-column>
          <el-table-column prop="lastValue" :label="tr('Input / 状态', 'Input / Status')" min-width="180" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
