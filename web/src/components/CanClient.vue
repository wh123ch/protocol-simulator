<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('send')
const bitrateOptions = [10000, 20000, 50000, 100000, 125000, 250000, 500000, 800000, 1000000]
const config = reactive({ portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1000, frameGapMs: 0, canBitrate: 500000, listenOnly: false })
const status = reactive({ state: 'stopped', connected: false, portName: '', canBitrate: 500000, rxFrames: 0, txFrames: 0, errFrames: 0, lastError: '' })
const txForm = reactive({ idHex: '123', isExt: false, isRtr: false, dlc: 4, dataHex: '11 22 33 44' })
const ctrlCmd = ref('F')
const lastLine = ref('')
const polls = ref([])

function buildConfigPayload() {
  return { ...config, baudRate: Number(config.baudRate) || 115200, dataBits: Number(config.dataBits) || 8, canBitrate: Number(config.canBitrate) || 500000 }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onSend() {
  try {
    const id = parseInt(String(txForm.idHex || '0').replace(/^0x/i, ''), 16) || 0
    const r = await invoke('send_frame', { id, isExt: txForm.isExt, isRtr: txForm.isRtr, dlc: Number(txForm.dlc), dataHex: txForm.dataHex })
    lastLine.value = r?.slcan || ''
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onCtrl(cmd) {
  try { await invoke('send_ctrl', { cmd }); ElMessage.success(tr(`已发送 SLCAN 命令 ${cmd}`, `Sent SLCAN command ${cmd}`)) }
  catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() {
  polls.value.push({ id: `cp-${Date.now()}`, enabled: true, canId: 0x123, isExt: false, isRTR: true, dlc: 4, dataHex: '', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' })
}
async function savePolls() {
  polls.value = await invoke('set_polls', polls.value.map((p) => ({ ...p, canId: Number(p.canId), dlc: Number(p.dlc), intervalMs: Number(p.intervalMs) || 1000 })))
  ElMessage.success(tr('已应用周期发送任务', 'Cyclic TX tasks applied'))
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('can:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('can:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin-bottom: 6px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 6px">
        <span class="muted">{{ tr('CAN 速率', 'CAN Bitrate') }}</span>
        <el-select v-model="config.canBitrate" :disabled="running" size="small" style="width: 112px">
          <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
        </el-select>
        <el-checkbox v-model="config.listenOnly" :disabled="running" size="small">{{ tr('只听 (L)', 'Listen-Only (L)') }}</el-checkbox>
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? `${tr('已打开', 'Opened')} ${status.portName} (TX:${status.txFrames} RX:${status.rxFrames} ERR:${status.errFrames})` : tr('未打开串口', 'Serial closed') }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('帧发送与 SLCAN 控制', 'Frame TX & SLCAN Ctrl')" name="send">
        <div class="section-card">
          <div class="toolbar-group">
            <span class="muted">ID(Hex)</span><el-input v-model="txForm.idHex" size="small" style="width: 95px" class="mono" />
            <el-checkbox v-model="txForm.isExt" size="small">29b EFF</el-checkbox>
            <el-checkbox v-model="txForm.isRtr" size="small">RTR</el-checkbox>
            <span v-if="txForm.isRtr" class="muted">DLC</span>
            <el-input-number v-if="txForm.isRtr" v-model="txForm.dlc" :min="0" :max="8" size="small" style="width: 68px" controls-position="right" />
            <el-input v-else v-model="txForm.dataHex" size="small" style="width: 190px" class="mono" :placeholder="tr('最多 8 字节 Hex', 'Up to 8 bytes Hex')" />
            <el-button size="small" type="primary" :icon="Promotion" @click="onSend">{{ tr('发送帧', 'Send Frame') }}</el-button>
          </div>
          <div v-if="lastLine" class="hex-box" style="margin-top: 6px">SLCAN TX: {{ lastLine }}\r</div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">{{ tr('Lawicel SLCAN 控制命令', 'Lawicel SLCAN Control Commands') }}</div>
          <div class="toolbar-group">
            <el-button size="small" @click="onCtrl('C')">{{ tr('C 关闭通道', 'C Close') }}</el-button>
            <el-button size="small" @click="onCtrl('S6')">{{ tr('S6 设 500k', 'S6 500k') }}</el-button>
            <el-button size="small" @click="onCtrl('O')">{{ tr('O 打开(正常)', 'O Open (Normal)') }}</el-button>
            <el-button size="small" @click="onCtrl('L')">{{ tr('L 打开(只听)', 'L Open (Listen)') }}</el-button>
            <el-button size="small" @click="onCtrl('F')">{{ tr('F 读/清状态', 'F Status') }}</el-button>
            <el-input v-model="ctrlCmd" size="small" style="width: 90px" class="mono" />
            <el-button size="small" type="primary" @click="onCtrl(ctrlCmd)">{{ tr('发送自定义', 'Send Custom') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期发送表', 'Cyclic TX Table')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('修改配置后点击“应用”下发', 'Click Apply after editing') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="CAN ID" width="90"><template #default="{ row }"><el-input-number v-model="row.canId" :min="0" size="small" controls-position="right" style="width: 72px" /></template></el-table-column>
          <el-table-column label="EFF" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.isExt" /></template></el-table-column>
          <el-table-column label="RTR" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.isRTR" /></template></el-table-column>
          <el-table-column :label="tr('数据 Hex', 'Data Hex')" min-width="135"><template #default="{ row }"><el-input v-model="row.dataHex" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="100" :step="100" size="small" controls-position="right" style="width: 84px" /></template></el-table-column>
          <el-table-column prop="lastValue" :label="tr('状态', 'Status')" width="140" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="92" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
