<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('cm')
const config = reactive({ host: '127.0.0.1', port: 34964, rtPort: 34962, stationName: 'protosim-ioc-1', l2Adapter: '', l2Mac: '', requestTimeoutMs: 4000, autoReconnect: true })
const dcpForm = reactive({ stationName: '', dstMac: '', newName: '', ip: '192.168.0.20', mask: '255.255.255.0', gw: '192.168.0.1', frameIdHex: 'C000', outputHex: 'AA' })
const dcpDevices = ref([])
const l2Res = ref(null)
const status = reactive({ state: 'stopped', remoteAddr: '', arUuid: '', arState: 'idle', rtPort: 34962, lastError: '', requests: 0 })

const rw = reactive({ slot: 0, subslot: 1, indexHex: 'AFF0', implicit: true, text: 'LINE2-UPDATED', dataHex: '' })
const rwRes = ref(null)
const rt = reactive({ slot: 2, subslot: 1, outputHex: 'AA' })
const rtRes = ref(null)
const alarms = ref([])
const polls = ref([])

const statusLabel = computed(() => status.state === 'connected' ? `${tr('已就绪', 'Ready')} (${status.arState || 'idle'})` : tr('未连接', 'Disconnected'))
function buildConfigPayload() { return { ...config, port: Number(config.port), rtPort: Number(config.rtPort) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  alarms.value = Array.isArray(s.alarms) ? s.alarms : []
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function arAction(cmd, msg) {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please connect first')); return }
  try {
    const r = await invoke(cmd)
    ElMessage.success(`${msg}: ${r.status || 'OK'}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRead() {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please connect first')); return }
  const idx = parseInt(rw.indexHex.replace(/^0x/i, ''), 16)
  if (Number.isNaN(idx)) { ElMessage.warning(tr('Index 格式应为十六进制，如 AFF0', 'Index must be hex, e.g. AFF0')); return }
  try {
    rwRes.value = await invoke('read_record', { api: 0, slot: Number(rw.slot), subslot: Number(rw.subslot), index: idx, implicit: rw.implicit })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onWrite() {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please connect first')); return }
  const idx = parseInt(rw.indexHex.replace(/^0x/i, ''), 16)
  if (Number.isNaN(idx)) { ElMessage.warning(tr('Index 格式应为十六进制', 'Index must be hex')); return }
  try {
    rwRes.value = await invoke('write_record', { api: 0, slot: Number(rw.slot), subslot: Number(rw.subslot), index: idx, text: rw.text, dataHex: rw.dataHex })
    if (rwRes.value?.error) ElMessage.warning(rwRes.value.status); else ElMessage.success(tr('写入成功', 'Write succeeded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRT() {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please connect first')); return }
  try {
    rtRes.value = await invoke('rt_exchange', { api: 0, slot: Number(rt.slot), subslot: Number(rt.subslot), outputHex: rt.outputHex })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAckAlarm(row) {
  try {
    alarms.value = await invoke('ack_alarm', { seq: row.seq, slot: row.slot, subslot: row.subslot, alarmType: row.alarmType })
    ElMessage.success(tr(`已确认 Alarm seq=${row.seq}`, `Acked Alarm seq=${row.seq}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `pn-${Date.now()}`, enabled: true, mode: 'rt', slot: 1, subslot: 1, index: 0xAFF0, intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success(tr('已应用轮询', 'Polls applied')) }
async function onDCPIdentify() {
  try {
    dcpDevices.value = (await invoke('dcp_identify', { stationName: dcpForm.stationName, timeoutMs: 1000 })) || []
    if (dcpDevices.value.length && !dcpForm.dstMac) dcpForm.dstMac = dcpDevices.value[0].mac
    ElMessage.success(tr(`DCP 发现 ${dcpDevices.value.length} 台设备`, `DCP found ${dcpDevices.value.length} device(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onDCPSet(signalFlash = false) {
  try {
    l2Res.value = await invoke('dcp_set', { dstMac: dcpForm.dstMac, stationName: signalFlash ? '' : dcpForm.newName, ip: signalFlash ? '' : dcpForm.ip, mask: dcpForm.mask, gw: dcpForm.gw, signalFlash })
    ElMessage.success(signalFlash ? tr('已发送 DCP Signal 闪烁指令', 'Sent DCP Signal flash') : tr('已发送 DCP SET', 'Sent DCP SET'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onL2RT() {
  try {
    const fid = parseInt(String(dcpForm.frameIdHex || 'C000').replace(/^0x/i, ''), 16) || 0xC000
    l2Res.value = await invoke('l2_rt_exchange', { dstMac: dcpForm.dstMac, frameId: fid, outputHex: dcpForm.outputHex })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onPTCP() {
  try { await invoke('l2_ptcp_announce'); ElMessage.success(tr('已发送 PTCP Announce (0xFF00)', 'Sent PTCP Announce (0xFF00)')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('pnio:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('pnio:client_alarms', (l) => { if (Array.isArray(l)) alarms.value = l }))
  unsubs.push(onEvent('pnio:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px">
      <div class="toolbar-group">
        <el-input v-model="config.host" :disabled="running" size="small" style="width: 120px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <span class="muted">RT_CLASS_UDP:</span>
        <el-input-number v-model="config.rtPort" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <el-input v-model="config.stationName" :disabled="running" size="small" style="width: 130px" class="mono" />
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>
    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('AR 与非循环 I&M 读写', 'AR & Acyclic I&M R/W')" name="cm">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <el-button size="small" type="primary" @click="arAction('connect_ar', 'Connect AR')">1. Connect AR</el-button>
            <el-button size="small" @click="arAction('control_prm_end', 'PrmEnd')">2. Control PrmEnd</el-button>
            <el-button size="small" type="warning" @click="arAction('release_ar', 'Release AR')">3. Release AR</el-button>
            <span v-if="status.arUuid" class="muted mono">AR: {{ status.arUuid }}</span>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <span class="muted">Slot</span><el-input-number v-model="rw.slot" :min="0" size="small" style="width: 75px" controls-position="right" />
            <span class="muted">Sub</span><el-input-number v-model="rw.subslot" :min="1" size="small" style="width: 75px" controls-position="right" />
            <span class="muted">Index(Hex)</span><el-input v-model="rw.indexHex" size="small" style="width: 85px" class="mono" />
            <el-checkbox v-model="rw.implicit" size="small">{{ tr('ReadImplicit (无需AR)', 'ReadImplicit (no AR)') }}</el-checkbox>
            <el-button size="small" type="primary" @click="onRead">Read</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF0';rw.implicit=true;onRead()">{{ tr('读 I&M0', 'Read I&M0') }}</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF1';rw.implicit=true;onRead()">{{ tr('读 I&M1', 'Read I&M1') }}</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF2';rw.implicit=true;onRead()">{{ tr('读 I&M2', 'Read I&M2') }}</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF3';rw.implicit=true;onRead()">{{ tr('读 I&M3', 'Read I&M3') }}</el-button>
            <el-button size="small" @click="rw.slot=1;rw.subslot=1;rw.indexHex='0001';rw.implicit=false;onRead()">{{ tr('读 Slot1/0x0001', 'Read Slot1/0x0001') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-input v-model="rw.text" size="small" style="width: 180px" :placeholder="tr('文本 (I&M1~4)', 'Text (I&M1–4)')" />
            <el-input v-model="rw.dataHex" size="small" style="width: 170px" class="mono" :placeholder="tr('或 Hex 如 01 02 03', 'or Hex e.g. 01 02 03')" />
            <el-button size="small" type="success" @click="onWrite">Write</el-button>
          </div>
          <div v-if="rwRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap; max-height: 160px; overflow: auto">
            {{ JSON.stringify(rwRes, null, 2) }}
          </div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">{{ tr('标准 RT_CLASS_UDP (34962) 循环交换（FrameID 0xC000/0xC001 + C_SDU + CycleCounter + DataStatus）', 'Standard RT_CLASS_UDP (34962) Cyclic Exchange (FrameID 0xC000/0xC001 + C_SDU + CycleCounter + DataStatus)') }}</div>
          <div class="toolbar-group">
            <span class="muted">Slot</span><el-input-number v-model="rt.slot" :min="0" size="small" style="width: 75px" controls-position="right" />
            <span class="muted">Sub</span><el-input-number v-model="rt.subslot" :min="1" size="small" style="width: 75px" controls-position="right" />
            <el-input v-model="rt.outputHex" size="small" style="width: 150px" class="mono" placeholder="Output C_SDU Hex" />
            <el-button size="small" type="primary" @click="onRT">{{ tr('RT 交换', 'RT Exchange') }}</el-button>
          </div>
          <div v-if="rtRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(rtRes) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="`${tr('RTA 报警', 'RTA Alarms')} (${alarms.length})`" name="alarm">
        <el-table :data="alarms" border stripe size="small" height="100%" :empty-text="tr('暂未收到设备端推送的 RTA-PDU 报警', 'No RTA-PDU alarms received from device')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column prop="seq" label="Seq" width="55" align="center" class-name="mono" />
          <el-table-column label="Slot/Sub" width="76" align="center" class-name="mono"><template #default="{ row }">{{ row.slot }}/{{ row.subslot }}</template></el-table-column>
          <el-table-column label="Type" width="80" class-name="mono"><template #default="{ row }">0x{{ Number(row.alarmType || 0).toString(16).toUpperCase().padStart(4, '0') }}</template></el-table-column>
          <el-table-column prop="message" :label="tr('报警内容', 'Alarm Message')" min-width="180" />
          <el-table-column :label="tr('操作', 'Actions')" width="84" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.acked" size="small" type="success">{{ tr('已确认', 'Acked') }}</el-tag>
              <el-button v-else size="small" link type="primary" @click="onAckAlarm(row)">{{ tr('确认', 'Ack') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane :label="tr('二层 DCP / RT / PTCP (Npcap)', 'L2 DCP / RT / PTCP (Npcap)')" name="l2">
        <div class="section-card">
          <L2AdapterBar v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :label="tr('Npcap 网卡', 'Npcap NIC')" />
          <div class="toolbar-group" style="margin-top: 8px">
            <el-input v-model="dcpForm.stationName" size="small" style="width: 195px" :placeholder="tr('站名过滤 (空=ALL)', 'Station filter (empty = ALL)')" />
            <el-button size="small" type="primary" @click="onDCPIdentify">{{ tr('DCP Identify 发现 (0xFEFE)', 'DCP Identify (0xFEFE)') }}</el-button>
            <el-button size="small" @click="onPTCP">{{ tr('发送 PTCP Announce', 'Send PTCP Announce') }}</el-button>
          </div>
          <el-table :data="dcpDevices" border stripe size="small" max-height="130" style="margin-top: 6px" :empty-text="tr('暂未发现设备', 'No devices discovered')">
            <el-table-column prop="mac" label="MAC" width="140" class-name="mono" />
            <el-table-column prop="stationName" :label="tr('站名', 'Station Name')" min-width="140" />
            <el-table-column prop="vendorId" label="Vendor" width="80" class-name="mono" />
            <el-table-column prop="deviceId" label="Device" width="80" class-name="mono" />
            <el-table-column prop="ip" label="IP" width="120" class-name="mono" />
            <el-table-column :label="tr('选定', 'Select')" width="68"><template #default="{ row }"><el-button size="small" link type="primary" @click="dcpForm.dstMac = row.mac">{{ tr('使用', 'Use') }}</el-button></template></el-table-column>
          </el-table>
          <div class="toolbar-group" style="margin-top: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('目标 MAC', 'Target MAC') }}</span><el-input v-model="dcpForm.dstMac" size="small" style="width: 145px" class="mono" placeholder="AA:BB:CC:DD:EE:FF" />
            <el-input v-model="dcpForm.newName" size="small" style="width: 155px" :placeholder="tr('新站名 (可选)', 'New name (optional)')" />
            <el-input v-model="dcpForm.ip" size="small" style="width: 115px" class="mono" placeholder="IP" />
            <el-button size="small" type="success" @click="onDCPSet(false)">DCP SET</el-button>
            <el-button size="small" @click="onDCPSet(true)">{{ tr('Signal 闪烁', 'Signal Flash') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-top: 6px">
            <span class="muted">L2 RT FrameID</span><el-input v-model="dcpForm.frameIdHex" size="small" style="width: 78px" class="mono" />
            <el-input v-model="dcpForm.outputHex" size="small" style="width: 130px" class="mono" placeholder="Output Hex" />
            <el-button size="small" type="primary" @click="onL2RT">{{ tr('L2 RT 交换 (0x8892)', 'L2 RT Exchange (0x8892)') }}</el-button>
          </div>
          <div v-if="l2Res" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(l2Res, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('周期读取 RT_CLASS_UDP 或 Record（配置点应用后生效）', 'Periodically reads RT_CLASS_UDP or Record (click Apply to activate)') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column :label="tr('模式', 'Mode')" width="105"><template #default="{ row }"><el-select v-model="row.mode" size="small"><el-option value="rt" label="RT I/O" /><el-option value="implicit" label="Implicit" /><el-option value="read" label="AR Read" /></el-select></template></el-table-column>
          <el-table-column label="Slot" width="70"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" size="small" controls-position="right" style="width: 52px" /></template></el-table-column>
          <el-table-column label="Index" width="80"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" size="small" controls-position="right" style="width: 64px" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 84px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
