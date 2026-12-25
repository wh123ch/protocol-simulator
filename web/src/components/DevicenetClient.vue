<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import SerialConfigBar from './SerialConfigBar.vue'

defineProps({ running: Boolean })
const tab = ref('io')
const bitrateOptions = [125000, 250000, 500000]
const config = reactive({ portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1500, frameGapMs: 0, canBitrate: 500000, masterMac: 0, slaveMac: 10, bodyFormat: 0 })
const status = reactive({ state: 'stopped', connected: false, portName: '', lastError: '' })
const outputHex = ref('12 34')
const ioRes = ref(null)
const expForm = reactive({ service: 0x0E, classHex: '01', instance: 1, hasAttr: true, attr: 1, dataHex: '', bodyFormat: 0 })
const expRes = ref(null)
const polls = ref([])

function buildConfigPayload() {
  return { ...config, baudRate: Number(config.baudRate) || 115200, dataBits: Number(config.dataBits) || 8, canBitrate: Number(config.canBitrate) || 500000, masterMac: Number(config.masterMac), slaveMac: Number(config.slaveMac), bodyFormat: Number(config.bodyFormat) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onPoll() {
  try { ioRes.value = await invoke('poll', { outputHex: outputHex.value }) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onStrobe() {
  try { ioRes.value = await invoke('bit_strobe') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onUCMMOpen() {
  try { expRes.value = await invoke('ucmm_open', { bodyFormat: Number(expForm.bodyFormat) }) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onExplicit() {
  try {
    expRes.value = await invoke('explicit', {
      service: Number(expForm.service),
      class: parseInt(String(expForm.classHex).replace(/^0x/i, ''), 16) || 1,
      instance: Number(expForm.instance),
      hasAttr: expForm.hasAttr,
      attr: Number(expForm.attr),
      dataHex: expForm.dataHex,
      bodyFormat: Number(expForm.bodyFormat),
    })
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `dn-${Date.now()}`, enabled: true, outputHex: '00 00', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() {
  polls.value = await invoke('set_polls', polls.value.map((p) => ({ ...p, intervalMs: Number(p.intervalMs) || 1000 })))
  ElMessage.success('已应用轮询配置')
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('dn:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('dn:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="section-card" style="margin-bottom: 6px">
      <SerialConfigBar v-model="config" :disabled="running" show-timeout />
      <div class="toolbar-group" style="margin-top: 6px">
        <span class="muted">速率</span>
        <el-select v-model="config.canBitrate" :disabled="running" size="small" style="width: 105px">
          <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
        </el-select>
        <span class="muted">主MAC</span><el-input-number v-model="config.masterMac" :disabled="running" :min="0" :max="63" size="small" style="width: 64px" controls-position="right" />
        <span class="muted">从MAC</span><el-input-number v-model="config.slaveMac" :disabled="running" :min="0" :max="63" size="small" style="width: 64px" controls-position="right" />
        <span class="status-pill" :class="{ running: status.connected }"><span class="dot"></span>{{ status.connected ? `已打开 ${status.portName}` : '未打开串口' }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="Poll / Bit-Strobe I/O" name="io">
        <div class="section-card">
          <div class="toolbar-group">
            <span class="muted">Output Hex</span><el-input v-model="outputHex" size="small" style="width: 160px" class="mono" />
            <el-button size="small" type="primary" @click="onPoll">Group 2 Poll</el-button>
            <el-button size="small" @click="onStrobe">Group 2 Bit-Strobe</el-button>
          </div>
          <div v-if="ioRes" class="hex-box" style="margin-top: 8px">{{ JSON.stringify(ioRes) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane label="Explicit 与 UCMM (0x4B)" name="exp">
        <div class="section-card">
          <div class="toolbar-group" style="flex-wrap: wrap">
            <el-select v-model="expForm.bodyFormat" size="small" style="width: 110px">
              <el-option :value="0" label="8/8" />
              <el-option :value="1" label="8/16" />
              <el-option :value="2" label="16/16" />
              <el-option :value="3" label="16/8" />
              <el-option :value="4" label="EPATH" />
            </el-select>
            <el-button size="small" @click="onUCMMOpen">Group 3 UCMM Open (0x4B)</el-button>
            <el-select v-model="expForm.service" size="small" style="width: 155px">
              <el-option :value="0x0E" label="0x0E Get_Attr_Single" />
              <el-option :value="0x10" label="0x10 Set_Attr_Single" />
              <el-option :value="0x05" label="0x05 Reset" />
            </el-select>
            <span class="muted">Class</span><el-input v-model="expForm.classHex" size="small" style="width: 60px" class="mono" />
            <span class="muted">Inst</span><el-input-number v-model="expForm.instance" :min="0" size="small" style="width: 66px" controls-position="right" />
            <el-checkbox v-model="expForm.hasAttr" size="small">Attr</el-checkbox>
            <el-input-number v-if="expForm.hasAttr" v-model="expForm.attr" :min="0" size="small" style="width: 62px" controls-position="right" />
            <el-input v-model="expForm.dataHex" size="small" style="width: 110px" class="mono" placeholder="写 Data Hex" />
            <el-button size="small" type="primary" @click="onExplicit">发送 Explicit</el-button>
          </div>
          <div v-if="expRes" class="hex-box" style="margin-top: 8px; white-space: pre-wrap">{{ JSON.stringify(expRes, null, 2) }}</div>
        </div>
      </el-tab-pane>
      <el-tab-pane label="周期轮询" name="poll">
        <div class="toolbar"><span class="muted">配置点应用后生效</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">新增</el-button><el-button size="small" type="primary" @click="savePolls">应用</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column label="启用" width="52" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="Output Hex" min-width="140"><template #default="{ row }"><el-input v-model="row.outputHex" size="small" class="mono" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 74px" /></template></el-table-column>
          <el-table-column prop="lastValue" label="Input Hex" min-width="180" class-name="mono" />
          <el-table-column prop="updatedAt" label="时间" width="95" class-name="mono" />
          <el-table-column label="操作" width="55"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
