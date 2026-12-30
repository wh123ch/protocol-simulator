<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import { mergePollResults } from '../utils/polls'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('esm')
const config = reactive({
  host: '127.0.0.1',
  transport: 'udp',
  port: 34980,
  l2Adapter: '',
  l2Mac: '',
  l2DstMac: 'FF:FF:FF:FF:FF:FF',
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})
const status = reactive({ state: 'stopped', transport: 'udp', remoteAddr: '', slaveCount: 0, lastError: '' })

const esmForm = reactive({ targetState: 0x08, slaveIdx: 0, setState: 0x02 })
const esmRes = ref(null)
const rawForm = reactive({ cmd: 0x07, adpHex: '0000', adoHex: '0000', dataHex: '', readLen: 2 })
const rawRes = ref(null)
const lrwForm = reactive({ ladHex: '00000000', dataHex: '00 00 00 00' })
const lrwRes = ref(null)

const mbxForm = reactive({ slaveIdx: 0, indexHex: '1008', subIndex: 0, dataHex: 'AA BB', filename: 'README.txt', idnHex: '8001' })
const mbxRes = ref(null)
const sdoList = ref([])
const polls = ref([])

const cmdOptions = computed(() => [
  { val: 0x00, label: '0x00 NOP' },
  { val: 0x01, label: tr('0x01 APRD (自增位置读)', '0x01 APRD (Auto-Inc Read)') },
  { val: 0x02, label: tr('0x02 APWR (自增位置写)', '0x02 APWR (Auto-Inc Write)') },
  { val: 0x03, label: '0x03 APRW' },
  { val: 0x04, label: tr('0x04 FPRD (配置地址读)', '0x04 FPRD (Configured Read)') },
  { val: 0x05, label: tr('0x05 FPWR (配置地址写)', '0x05 FPWR (Configured Write)') },
  { val: 0x06, label: '0x06 FPRW' },
  { val: 0x07, label: tr('0x07 BRD (广播读)', '0x07 BRD (Broadcast Read)') },
  { val: 0x08, label: tr('0x08 BWR (广播写)', '0x08 BWR (Broadcast Write)') },
  { val: 0x09, label: '0x09 BRW' },
  { val: 0x0A, label: tr('0x0A LRD (逻辑读)', '0x0A LRD (Logical Read)') },
  { val: 0x0B, label: tr('0x0B LWR (逻辑写)', '0x0B LWR (Logical Write)') },
  { val: 0x0C, label: tr('0x0C LRW (逻辑读写)', '0x0C LRW (Logical R/W)') },
  { val: 0x0D, label: '0x0D ARMW' },
  { val: 0x0E, label: '0x0E FRMW' },
])

const statusLabel = computed(() => {
  if (status.state === 'connected') return `${tr('已连接', 'Connected')} (${String(status.transport || config.transport).toUpperCase()}, ${status.slaveCount || 0} ${tr('从站', 'slave(s)')})`
  if (status.state === 'reconnecting') return tr('重连中...', 'Reconnecting...')
  if (status.state === 'disconnected') return tr('已断开', 'Disconnected')
  return tr('未连接', 'Disconnected')
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port),
    requestTimeoutMs: Number(config.requestTimeoutMs),
    reconnectIntervalMs: Number(config.reconnectIntervalMs),
  }
}
defineExpose({ buildConfigPayload })

function parseHexNum(s, fallback = 0) {
  const cleaned = String(s || '').trim().replace(/^0x/i, '')
  if (!cleaned) return fallback
  const n = parseInt(cleaned, 16)
  return Number.isNaN(n) ? fallback : n
}

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  polls.value = Array.isArray(s.polls) ? s.polls : []
}

async function onReconnect() {
  try {
    await invoke('reconnect')
    ElMessage.success(tr('重连成功', 'Reconnected'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onConfigInit() {
  try {
    esmRes.value = await invoke('config_init', { targetState: Number(esmForm.targetState) })
    ElMessage.success(tr(`扫描完成：发现 ${esmRes.value?.slaveCount ?? 0} 个从站`, `Scan complete: found ${esmRes.value?.slaveCount ?? 0} slave(s)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSetState() {
  try {
    esmRes.value = await invoke('set_state', { slaveIdx: Number(esmForm.slaveIdx), state: Number(esmForm.setState) })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onRawCmd() {
  try {
    rawRes.value = await invoke('raw_cmd', {
      cmd: Number(rawForm.cmd),
      adp: parseHexNum(rawForm.adpHex),
      ado: parseHexNum(rawForm.adoHex),
      dataHex: rawForm.dataHex,
      readLen: Number(rawForm.readLen),
    })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onLRW() {
  try {
    lrwRes.value = await invoke('lrw', { lad: parseHexNum(lrwForm.ladHex), dataHex: lrwForm.dataHex })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSDORead() {
  try {
    mbxRes.value = await invoke('sdo_read', { slaveIdx: Number(mbxForm.slaveIdx), index: parseHexNum(mbxForm.indexHex), subIndex: Number(mbxForm.subIndex) })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSDOWrite() {
  try {
    mbxRes.value = await invoke('sdo_write', { slaveIdx: Number(mbxForm.slaveIdx), index: parseHexNum(mbxForm.indexHex), subIndex: Number(mbxForm.subIndex), dataHex: mbxForm.dataHex })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSDOInfoList() {
  try {
    sdoList.value = await invoke('sdo_info_list', { slaveIdx: Number(mbxForm.slaveIdx) })
    mbxRes.value = { odCount: sdoList.value?.length || 0, indices: sdoList.value }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onFoERead() {
  try {
    mbxRes.value = await invoke('foe_read', { slaveIdx: Number(mbxForm.slaveIdx), filename: mbxForm.filename })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSoERead() {
  try {
    mbxRes.value = await invoke('soe_read', { slaveIdx: Number(mbxForm.slaveIdx), idn: parseHexNum(mbxForm.idnHex) })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onEoEGetIP() {
  try {
    mbxRes.value = await invoke('eoe_get_ip', { slaveIdx: Number(mbxForm.slaveIdx) })
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({
    id: `ecat-${Date.now()}`, enabled: true, mode: 'lrw', slaveIdx: 0, lad: 0, odIndex: 0x6000, odSub: 1,
    outHex: '00 00 00 00', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '',
  })
}
async function savePolls() {
  polls.value = await invoke('set_polls', polls.value.map((p) => ({
    ...p, slaveIdx: Number(p.slaveIdx || 0), lad: Number(p.lad || 0), odIndex: Number(p.odIndex || 0), odSub: Number(p.odSub || 0), intervalMs: Number(p.intervalMs || 1000),
  })))
  ElMessage.success(tr('已应用轮询配置', 'Poll config applied'))
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('ecat:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('ecat:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap; gap: 6px">
      <div class="toolbar-group">
        <el-input v-if="config.transport !== 'l2'" v-model="config.host" :disabled="running" size="small" style="width: 120px" :placeholder="tr('主站目标 IP', 'Target host IP')" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 135px">
          <el-option value="udp" label="UDP" />
          <el-option value="tcp" label="TCP" />
          <el-option value="l2" label="L2 0x88A4 (Npcap)" />
        </el-select>
        <el-input-number v-if="config.transport !== 'l2'" v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" />
        <el-input v-if="config.transport === 'l2'" v-model="config.l2DstMac" :disabled="running" size="small" class="mono" style="width: 175px" :placeholder="tr('目标 MAC (默认广播)', 'Target MAC (default bcast)')" />
        <el-checkbox v-if="config.transport === 'tcp'" v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto-Reconnect') }}</el-checkbox>
        <el-input-number v-if="config.transport === 'tcp' && config.autoReconnect" v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :step="500" size="small" style="width: 85px" controls-position="right" />
        <el-button v-if="running && config.transport === 'tcp'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('扫描与状态机 (ESM)', 'Scan & ESM State')" name="esm">
        <div class="section-card">
          <div class="section-title">{{ tr('一键 ConfigInit（BRD 扫描 → APWR 配站地址 → SM0/1 → FMMU0/1 → 状态迁移）', 'One-click ConfigInit (BRD Scan → APWR Addr → SM0/1 → FMMU0/1 → State Transition)') }}</div>
          <div class="toolbar-group">
            <span class="muted">{{ tr('目标状态', 'Target State') }}</span>
            <el-select v-model="esmForm.targetState" size="small" style="width: 140px">
              <el-option :value="0x01" label="INIT (0x01)" />
              <el-option :value="0x02" label="PRE_OP (0x02)" />
              <el-option :value="0x04" label="SAFE_OP (0x04)" />
              <el-option :value="0x08" label="OP (0x08)" />
            </el-select>
            <el-button size="small" type="primary" @click="onConfigInit">{{ tr('扫描并初始化', 'Scan & Init') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-top: 8px">
            <span class="muted">{{ tr('单站状态切换：从站 #', 'Single Slave State: Slave #') }}</span>
            <el-input-number v-model="esmForm.slaveIdx" :min="0" size="small" style="width: 68px" controls-position="right" />
            <el-select v-model="esmForm.setState" size="small" style="width: 155px">
              <el-option :value="0x01" label="INIT (0x01)" />
              <el-option :value="0x02" label="PRE_OP (0x02)" />
              <el-option :value="0x03" label="BOOT (0x03)" />
              <el-option :value="0x04" label="SAFE_OP (0x04)" />
              <el-option :value="0x08" label="OP (0x08)" />
              <el-option :value="0x11" label="INIT+ACK (0x11)" />
            </el-select>
            <el-button size="small" @click="onSetState">{{ tr('写入 ALCTL (0x0120)', 'Write ALCTL (0x0120)') }}</el-button>
          </div>
          <div v-if="esmRes" class="hex-box" style="margin-top: 8px; white-space: pre-wrap; max-height: 170px; overflow: auto">{{ JSON.stringify(esmRes, null, 2) }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('15 命令调试 & LRW', '15 Cmd Debug & LRW')" name="cmd">
        <div class="section-card">
          <div class="section-title">{{ tr('原始 EtherCAT Datagram (Cmd / ADP / ADO)', 'Raw EtherCAT Datagram (Cmd / ADP / ADO)') }}</div>
          <div class="toolbar-group">
            <el-select v-model="rawForm.cmd" size="small" style="width: 215px">
              <el-option v-for="o in cmdOptions" :key="o.val" :value="o.val" :label="o.label" />
            </el-select>
            <span class="muted">ADP</span><el-input v-model="rawForm.adpHex" size="small" style="width: 72px" class="mono" />
            <span class="muted">ADO</span><el-input v-model="rawForm.adoHex" size="small" style="width: 72px" class="mono" />
            <span class="muted">{{ tr('读字节', 'Read Len') }}</span><el-input-number v-model="rawForm.readLen" :min="1" :max="1486" size="small" style="width: 78px" controls-position="right" />
            <el-input v-model="rawForm.dataHex" size="small" style="width: 175px" class="mono" :placeholder="tr('写载荷 Hex (可选)', 'Write payload Hex (opt.)')" />
            <el-button size="small" type="primary" @click="onRawCmd">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <div v-if="rawRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(rawRes, null, 2) }}</div>
        </div>
        <div class="section-card" style="margin-top: 8px">
          <div class="section-title">{{ tr('逻辑进程数据交换 (LRW / FMMU)', 'Logical Process Data Exchange (LRW / FMMU)') }}</div>
          <div class="toolbar-group">
            <span class="muted">LAD (Hex)</span><el-input v-model="lrwForm.ladHex" size="small" style="width: 100px" class="mono" />
            <el-input v-model="lrwForm.dataHex" size="small" style="width: 180px" class="mono" :placeholder="tr('数据 Hex', 'Data Hex')" />
            <el-button size="small" type="success" @click="onLRW">{{ tr('执行 LRW', 'Run LRW') }}</el-button>
          </div>
          <div v-if="lrwRes" class="hex-box" style="margin-top: 6px; white-space: pre-wrap">{{ JSON.stringify(lrwRes) }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="CoE / FoE / SoE / EoE" name="mbx">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">{{ tr('目标从站 #', 'Slave #') }}</span>
            <el-input-number v-model="mbxForm.slaveIdx" :min="0" size="small" style="width: 68px" controls-position="right" />
            <span class="muted">{{ tr('CoE 索引(Hex)', 'CoE Idx (Hex)') }}</span><el-input v-model="mbxForm.indexHex" size="small" style="width: 78px" class="mono" />
            <span class="muted">{{ tr('子索引', 'SubIdx') }}</span><el-input-number v-model="mbxForm.subIndex" :min="0" :max="255" size="small" style="width: 68px" controls-position="right" />
            <el-input v-model="mbxForm.dataHex" size="small" style="width: 135px" class="mono" :placeholder="tr('写数据 Hex', 'Write Hex')" />
            <el-button size="small" type="primary" @click="onSDORead">{{ tr('SDO 读', 'SDO Read') }}</el-button>
            <el-button size="small" type="success" @click="onSDOWrite">{{ tr('SDO 写', 'SDO Write') }}</el-button>
            <el-button size="small" @click="onSDOInfoList">{{ tr('OD 列表', 'OD List') }}</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px">
            <span class="muted">{{ tr('FoE 文件', 'FoE File') }}</span><el-input v-model="mbxForm.filename" size="small" style="width: 145px" class="mono" />
            <el-button size="small" @click="onFoERead">{{ tr('FoE 读取', 'FoE Read') }}</el-button>
            <span class="muted" style="margin-left: 8px">SoE IDN(Hex)</span><el-input v-model="mbxForm.idnHex" size="small" style="width: 80px" class="mono" />
            <el-button size="small" @click="onSoERead">{{ tr('SoE 读取', 'SoE Read') }}</el-button>
            <el-button size="small" style="margin-left: 8px" @click="onEoEGetIP">EoE GetIP</el-button>
          </div>
          <div v-if="mbxRes" class="hex-box" style="white-space: pre-wrap; max-height: 190px; overflow: auto">{{ JSON.stringify(mbxRes, null, 2) }}</div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期轮询', 'Periodic Polling')" name="poll">
        <div class="toolbar">
          <span class="muted">{{ tr('修改配置后需点击“应用”下发；轮询仅刷新最新值列', 'Click Apply after editing; polling updates only the latest value column') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button>
            <el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button>
          </div>
        </div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column :label="tr('模式', 'Mode')" width="95"><template #default="{ row }"><el-select v-model="row.mode" size="small"><el-option value="lrw" label="LRW" /><el-option value="sdo" label="SDO" /><el-option value="alstat" label="AL Stat" /></el-select></template></el-table-column>
          <el-table-column :label="tr('从站#', 'Slave #')" width="74"><template #default="{ row }"><el-input-number v-model="row.slaveIdx" :min="0" size="small" controls-position="right" style="width: 54px" /></template></el-table-column>
          <el-table-column label="LAD/Idx" width="82"><template #default="{ row }"><el-input-number v-if="row.mode === 'lrw'" v-model="row.lad" :min="0" size="small" controls-position="right" style="width: 66px" /><el-input-number v-else v-model="row.odIndex" :min="0" size="small" controls-position="right" style="width: 66px" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="110"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 84px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
