<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('nmt')
const bitrateOptions = [10000, 20000, 50000, 100000, 125000, 250000, 500000, 800000, 1000000]
const config = reactive({ portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, canBitrate: 500000, nodeId: 1, syncCntOvf: 0 })
const status = reactive({ state: 'stopped', connected: false, portName: '', lastHB: '', lastEMCY: '', syncCount: 0, lastError: '' })
const nmtNodeId = ref(0)
const rpdoHex = ref('7B')
const sdoForm = reactive({ nodeId: 1, indexHex: '1008', subIndex: 0, dataHex: '11 22 33 44', useBlock: false })
const sdoRes = ref(null)
const lssVendorHex = ref('00000100')
const lssRes = ref(null)
const polls = ref([])

function buildConfigPayload() {
  return { ...config, baudRate: Number(config.baudRate) || 115200, dataBits: Number(config.dataBits) || 8, canBitrate: Number(config.canBitrate) || 500000, nodeId: Number(config.nodeId), syncCntOvf: Number(config.syncCntOvf || 0) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function nmt(cmd) {
  try { await invoke('nmt', { cmd, nodeId: Number(nmtNodeId.value) }); ElMessage.success(tr('NMT 已发送', 'NMT sent')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function sdoRead() {
  try {
    sdoRes.value = await invoke('sdo_read', { nodeId: Number(sdoForm.nodeId), index: parseInt(sdoForm.indexHex.replace(/^0x/i, ''), 16), subIndex: Number(sdoForm.subIndex), useBlock: sdoForm.useBlock })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function sdoWrite() {
  try {
    sdoRes.value = await invoke('sdo_write', { nodeId: Number(sdoForm.nodeId), index: parseInt(sdoForm.indexHex.replace(/^0x/i, ''), 16), subIndex: Number(sdoForm.subIndex), dataHex: sdoForm.dataHex, useBlock: sdoForm.useBlock })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function lssCmd(cs, b1 = 0) {
  try { lssRes.value = await invoke('lss_cmd', { cs, argU32: 0, b1 }) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function lssFastscan() {
  try { lssRes.value = await invoke('lss_fastscan', { vendorId: parseInt(lssVendorHex.value.replace(/^0x/i, ''), 16) || 0 }) }
  catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `co-${Date.now()}`, enabled: true, nodeId: 1, index: 0x6000, subIndex: 1, intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() {
  polls.value = await invoke('set_polls', polls.value.map((p) => ({ ...p, nodeId: Number(p.nodeId), index: Number(p.index), subIndex: Number(p.subIndex), intervalMs: Number(p.intervalMs) || 1000 })))
  ElMessage.success(tr('已应用轮询配置', 'Poll config applied'))
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('co:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('co:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin-bottom: 6px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 6px">
        <span class="muted">{{ tr('CAN 速率', 'CAN Bitrate') }}</span>
        <el-select v-model="config.canBitrate" :disabled="running" size="small" style="width: 110px">
          <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
        </el-select>
        <span class="muted">{{ tr('SYNC 上限(0x1019)', 'SYNC Limit (0x1019)') }}</span><el-input-number v-model="config.syncCntOvf" :disabled="running" :min="0" :max="240" size="small" style="width: 72px" controls-position="right" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? `${tr('已打开', 'Opened')} ${status.portName}` : tr('未打开串口', 'Serial closed') }}</span>
        <span v-if="status.lastHB" class="muted mono">HB: {{ status.lastHB }}</span>
        <span v-if="status.lastEMCY" class="mono" style="color: var(--err)">EMCY: {{ status.lastEMCY }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="NMT / SYNC / PDO" name="nmt">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('目标 Node-ID (0=全部)', 'Target Node-ID (0=All)') }}</span><el-input-number v-model="nmtNodeId" :min="0" :max="127" size="small" style="width: 72px" controls-position="right" />
            <el-button size="small" type="success" @click="nmt(0x01)">Start (0x01)</el-button>
            <el-button size="small" @click="nmt(0x80)">Pre-Op (0x80)</el-button>
            <el-button size="small" type="warning" @click="nmt(0x02)">Stop (0x02)</el-button>
            <el-button size="small" type="danger" @click="nmt(0x81)">Reset Node (0x81)</el-button>
            <el-button size="small" @click="nmt(0x82)">Reset Comm (0x82)</el-button>
          </div>
          <div class="toolbar-group">
            <el-button size="small" type="primary" @click="invoke('sync')">{{ tr('发送 SYNC (0x080)', 'Send SYNC (0x080)') }}</el-button>
            <el-button size="small" @click="invoke('time')">{{ tr('发送 TIME (0x100)', 'Send TIME (0x100)') }}</el-button>
            <span class="muted" style="margin-left: 10px">RPDO1 Hex</span><el-input v-model="rpdoHex" size="small" style="width: 110px" class="mono" />
            <el-button size="small" @click="invoke('rpdo1', { nodeId: sdoForm.nodeId, dataHex: rpdoHex })">{{ tr('发送 RPDO1', 'Send RPDO1') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('SDO (加速/分段/块+CRC16)', 'SDO (Exp/Seg/Block+CRC16)')" name="sdo">
        <div class="section-card">
          <div class="toolbar-group" style="flex-wrap: wrap">
            <span class="muted">Node</span><el-input-number v-model="sdoForm.nodeId" :min="1" :max="127" size="small" style="width: 68px" controls-position="right" />
            <span class="muted">Index(Hex)</span><el-input v-model="sdoForm.indexHex" size="small" style="width: 82px" class="mono" />
            <span class="muted">Sub</span><el-input-number v-model="sdoForm.subIndex" :min="0" :max="255" size="small" style="width: 66px" controls-position="right" />
            <el-checkbox v-model="sdoForm.useBlock" size="small">{{ tr('Block 模式 (CRC-16-CCITT)', 'Block Mode (CRC-16-CCITT)') }}</el-checkbox>
            <el-button size="small" type="primary" @click="sdoRead">{{ tr('SDO Upload (读)', 'SDO Upload (Read)') }}</el-button>
            <el-input v-model="sdoForm.dataHex" size="small" style="width: 165px" class="mono" :placeholder="tr('写数据 Hex', 'Write Hex')" />
            <el-button size="small" type="success" @click="sdoWrite">{{ tr('SDO Download (写)', 'SDO Download (Write)') }}</el-button>
          </div>
          <div v-if="sdoRes" class="hex-box" style="margin-top: 8px; white-space: pre-wrap">{{ JSON.stringify(sdoRes, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane label="CiA 305 LSS" name="lss">
        <div class="section-card">
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-button size="small" @click="lssCmd(0x04, 1)">Switch Global → Config</el-button>
            <el-button size="small" @click="lssCmd(0x04, 0)">Switch Global → Wait</el-button>
            <el-button size="small" @click="lssCmd(0x5A)">Inquire Vendor</el-button>
            <el-button size="small" @click="lssCmd(0x5E)">Inquire Node-ID</el-button>
            <span class="muted">Vendor(Hex)</span><el-input v-model="lssVendorHex" size="small" style="width: 105px" class="mono" />
            <el-button size="small" type="primary" @click="lssFastscan">Fastscan (0x51)</el-button>
          </div>
          <div v-if="lssRes" class="hex-box" style="margin-top: 8px; white-space: pre-wrap">{{ JSON.stringify(lssRes, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('配置点应用后生效；轮询仅刷新最新值列', 'Click Apply to activate; polling updates only the latest value column') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="Node" width="68"><template #default="{ row }"><el-input-number v-model="row.nodeId" :min="1" :max="127" size="small" controls-position="right" style="width: 52px" /></template></el-table-column>
          <el-table-column label="Index" width="84"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" size="small" controls-position="right" style="width: 68px" /></template></el-table-column>
          <el-table-column label="Sub" width="66"><template #default="{ row }"><el-input-number v-model="row.subIndex" :min="0" size="small" controls-position="right" style="width: 50px" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 84px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="200"><template #default="{ row }"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else class="mono">{{ row.lastValue || '-' }}</span></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
