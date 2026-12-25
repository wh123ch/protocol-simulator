<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'

defineProps({ running: Boolean })
const tab = ref('cm')
const config = reactive({ host: '127.0.0.1', port: 34964, rtPort: 34962, stationName: 'protosim-ioc-1', requestTimeoutMs: 4000, autoReconnect: true })
const status = reactive({ state: 'stopped', remoteAddr: '', arUuid: '', arState: 'idle', rtPort: 34962, lastError: '', requests: 0 })

const rw = reactive({ slot: 0, subslot: 1, indexHex: 'AFF0', implicit: true, text: 'LINE2-UPDATED', dataHex: '' })
const rwRes = ref(null)
const rt = reactive({ slot: 2, subslot: 1, outputHex: 'AA' })
const rtRes = ref(null)
const alarms = ref([])
const polls = ref([])

const statusLabel = computed(() => status.state === 'connected' ? `已就绪 (${status.arState || 'idle'})` : '未连接')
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
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  try {
    const r = await invoke(cmd)
    ElMessage.success(`${msg}: ${r.status || 'OK'}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRead() {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  const idx = parseInt(rw.indexHex.replace(/^0x/i, ''), 16)
  if (Number.isNaN(idx)) { ElMessage.warning('Index 格式应为十六进制，如 AFF0'); return }
  try {
    rwRes.value = await invoke('read_record', { api: 0, slot: Number(rw.slot), subslot: Number(rw.subslot), index: idx, implicit: rw.implicit })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onWrite() {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  const idx = parseInt(rw.indexHex.replace(/^0x/i, ''), 16)
  if (Number.isNaN(idx)) { ElMessage.warning('Index 格式应为十六进制'); return }
  try {
    rwRes.value = await invoke('write_record', { api: 0, slot: Number(rw.slot), subslot: Number(rw.subslot), index: idx, text: rw.text, dataHex: rw.dataHex })
    if (rwRes.value?.error) ElMessage.warning(rwRes.value.status); else ElMessage.success('写入成功')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRT() {
  if (status.state !== 'connected') { ElMessage.warning('请先启动连接'); return }
  try {
    rtRes.value = await invoke('rt_exchange', { api: 0, slot: Number(rt.slot), subslot: Number(rt.subslot), outputHex: rt.outputHex })
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onAckAlarm(row) {
  try {
    alarms.value = await invoke('ack_alarm', { seq: row.seq, slot: row.slot, subslot: row.subslot, alarmType: row.alarmType })
    ElMessage.success(`已确认 Alarm seq=${row.seq}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `pn-${Date.now()}`, enabled: true, mode: 'rt', slot: 1, subslot: 1, index: 0xAFF0, intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success('已应用轮询') }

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
      <el-tab-pane label="AR 与非循环 I&M 读写" name="cm">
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
            <el-checkbox v-model="rw.implicit" size="small">ReadImplicit (无需AR)</el-checkbox>
            <el-button size="small" type="primary" @click="onRead">Read</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF0';rw.implicit=true;onRead()">读 I&M0</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF1';rw.implicit=true;onRead()">读 I&M1</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF2';rw.implicit=true;onRead()">读 I&M2</el-button>
            <el-button size="small" @click="rw.slot=0;rw.subslot=1;rw.indexHex='AFF3';rw.implicit=true;onRead()">读 I&M3</el-button>
            <el-button size="small" @click="rw.slot=1;rw.subslot=1;rw.indexHex='0001';rw.implicit=false;onRead()">读 Slot1/0x0001</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-input v-model="rw.text" size="small" style="width: 180px" placeholder="文本 (I&M1~4)" />
            <el-input v-model="rw.dataHex" size="small" style="width: 160px" class="mono" placeholder="或 Hex 如 01 02 03" />
            <el-button size="small" type="success" @click="onWrite">Write</el-button>
          </div>
          <div v-if="rwRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap; max-height: 160px; overflow: auto">
            {{ JSON.stringify(rwRes, null, 2) }}
          </div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">标准 RT_CLASS_UDP (34962) 循环交换（FrameID 0xC000/0xC001 + C_SDU + CycleCounter + DataStatus）</div>
          <div class="toolbar-group">
            <span class="muted">Slot</span><el-input-number v-model="rt.slot" :min="0" size="small" style="width: 75px" controls-position="right" />
            <span class="muted">Sub</span><el-input-number v-model="rt.subslot" :min="1" size="small" style="width: 75px" controls-position="right" />
            <el-input v-model="rt.outputHex" size="small" style="width: 150px" class="mono" placeholder="Output C_SDU Hex" />
            <el-button size="small" type="primary" @click="onRT">RT 交换</el-button>
          </div>
          <div v-if="rtRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(rtRes) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane :label="`RTA 报警 (${alarms.length})`" name="alarm">
        <el-table :data="alarms" border stripe size="small" height="100%" empty-text="暂未收到设备端推送的 RTA-PDU 报警">
          <el-table-column prop="time" label="时间" width="95" class-name="mono" />
          <el-table-column prop="seq" label="Seq" width="55" align="center" class-name="mono" />
          <el-table-column label="Slot/Sub" width="76" align="center" class-name="mono"><template #default="{ row }">{{ row.slot }}/{{ row.subslot }}</template></el-table-column>
          <el-table-column label="Type" width="80" class-name="mono"><template #default="{ row }">0x{{ Number(row.alarmType || 0).toString(16).toUpperCase().padStart(4, '0') }}</template></el-table-column>
          <el-table-column prop="message" label="报警内容" min-width="180" />
          <el-table-column label="操作" width="78" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.acked" size="small" type="success">已确认</el-tag>
              <el-button v-else size="small" link type="primary" @click="onAckAlarm(row)">确认</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar"><span class="muted">周期读取 RT_CLASS_UDP 或 Record（配置点应用后生效）</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="模式" width="105"><template #default="{ row }"><el-select v-model="row.mode" size="small"><el-option value="rt" label="RT I/O" /><el-option value="implicit" label="Implicit" /><el-option value="read" label="AR Read" /></el-select></template></el-table-column>
          <el-table-column label="Slot" width="70"><template #default="{ row }"><el-input-number v-model="row.slot" :min="0" size="small" controls-position="right" style="width: 52px" /></template></el-table-column>
          <el-table-column label="Index" width="80"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" size="small" controls-position="right" style="width: 64px" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="95"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 78px" /></template></el-table-column>
          <el-table-column label="最新值 / 错误" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" label="时间" width="95" class-name="mono" />
          <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
