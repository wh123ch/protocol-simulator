<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

defineProps({ running: Boolean })
const tab = ref('device')
const configPath = ref('')
const listenAddr = ref('')
const device = reactive({ macId: 10, bitrate: 500000, inputHex: 'A5 5A', outputHex: '00 00' })
const bitrateOptions = [125000, 250000, 500000]
const opOptions = [
  { value: 'G2:5', label: 'Group 2 Poll Cmd' },
  { value: 'G2:0', label: 'Group 2 Bit-Strobe' },
  { value: 'G2:4', label: 'Group 2 Explicit Req' },
  { value: 'G3:384', label: 'Group 3 UCMM Req' },
]
const errorCodeOptions = [{ value: '0x08', label: 'CIP Service Not Supported' }]

function defaultGovernance() {
  return { maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: [], responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [] }
}

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
  dupChecks: 0, rejected: 0,
})

const config = reactive({
  portName: '', baudRate: 115200, dataBits: 8, parity: 'N', stopBits: '1', timeoutMs: 1000, frameGapMs: 0,
  canBitrate: 500000, macId: 10, vendorId: 1, deviceType: 7, productCode: 256, productName: 'ProtoSim-DN10',
  serialNumber: 0x20260010, bodyFormat: 0, dupCheckDelay: 1000, inputHex: 'A5 5A', outputHex: '00 00',
  governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('Dup MAC 探测', 'Dup MAC Checks'), value: stats.dupChecks ?? 0 },
  { label: tr('拒绝非法帧', 'Rejected Frames'), value: stats.rejected ?? 0, tone: (stats.rejected ?? 0) > 0 ? 'warn' : '' },
])

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 115200,
    dataBits: Number(config.dataBits) || 8,
    canBitrate: Number(config.canBitrate) || 500000,
    macId: Number(config.macId),
    vendorId: Number(config.vendorId),
    productCode: Number(config.productCode),
    serialNumber: Number(config.serialNumber),
    bodyFormat: Number(config.bodyFormat),
    dupCheckDelay: Number(config.dupCheckDelay),
    governance: { ...config.governance, responseDelayMs: Number(config.governance.responseDelayMs) || 0 },
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) {
    const { governance, ...rest } = s.config
    Object.assign(config, rest)
    if (governance) Object.assign(config.governance, governance)
  }
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  if (s.device) Object.assign(device, s.device)
  if (s.stats) Object.assign(stats, s.stats)
}

async function onUpdateInput() {
  try { await invoke('update_input', { inputHex: device.inputHex }); await loadSnapshot(false); ElMessage.success(tr('Assembly 101 输入映像已更新', 'Assembly 101 input image updated')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 devicenet-server.json', 'Saved devicenet-server.json')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onReset() {
  try { await invoke('reset_config'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try { await invoke('save_governance', config.governance); await loadSnapshot(false); ElMessage.success(tr('治理规则已保存', 'Governance rules saved')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() {
  try { await invoke('reset_stats'); await loadSnapshot(false); ElMessage.success(tr('统计已清零', 'Stats reset')) }
  catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
onMounted(async () => { await loadSnapshot(true); timer = setInterval(() => loadSnapshot(false), 2000) })
onBeforeUnmount(() => { if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('DeviceNet 节点与映像', 'DeviceNet Node & Image')" name="device">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">MAC ID (0..63)</div><div class="stat-val ok">{{ device.macId }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('CAN 速率', 'CAN Bitrate') }}</div><div class="stat-val">{{ device.bitrate / 1000 }} kbps</div></div>
        <div class="stat-card"><div class="stat-label">RX / TX</div><div class="stat-val">{{ stats.totalRx }} / {{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('拒绝 EFF/RTR/ERR', 'Rejected EFF/RTR/ERR') }}</div><div class="stat-val" :class="stats.rejected ? 'warn' : ''">{{ stats.rejected }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">{{ tr('SLCAN 串口', 'SLCAN Serial') }}: {{ listenAddr || config.portName || tr('未打开', 'Closed') }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('Assembly I/O 映像（公开标准边界：Inst 101=Input, Inst 100=Output, Attr 3）', 'Assembly I/O Image (Public spec: Inst 101=Input, Inst 100=Output, Attr 3)') }}</div>
        <div class="toolbar-group">
          <span class="muted">Input Hex (Inst 101)</span>
          <el-input v-model="device.inputHex" size="small" style="width: 190px" class="mono" />
          <el-button size="small" type="primary" @click="onUpdateInput">{{ tr('写入 Input', 'Write Input') }}</el-button>
          <span class="muted" style="margin-left: 12px">Output (Inst 100):</span>
          <span class="mono">{{ device.outputHex || '-' }}</span>
        </div>
        <el-alert type="info" :closable="false" style="margin-top: 8px" :title="tr('规范边界说明：Group 1~4、Explicit 8/8~16/16/EPATH、UCMM 0x4B/4C、Identity(0x01)/MR(0x02) 已对照本地 Wireshark 源码核实；DeviceNet(0x03) 扩展属性、Class 0x03 0x4B/0x4C、Assembly(0x04)、分片 ACK 状态码与 0x94 错误服务待 ODVA Vol.3 原件复核。', 'Spec note: Group 1–4, Explicit 8/8–16/16/EPATH, UCMM 0x4B/4C, Identity(0x01)/MR(0x02) are verified against local Wireshark source; DeviceNet(0x03) extended attributes, Class 0x03 0x4B/0x4C, Assembly(0x04), fragment ACK status, and 0x94 error service remain pending ODVA Vol.3 review.')" />
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane mode="serial" :show-access-control="false" :can-disconnect="false" :running="running" :listen-addr="listenAddr" :stats="stats" :extra-stats="extraStats" @reset-stats="resetStats" />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane mode="serial" :governance="config.governance" :op-options="opOptions" :error-code-options="errorCodeOptions" :target-placeholder="tr('可留空=全部', 'Optional = all')" :sim-note="tr('按周期自动更新 Assembly 101 Input 前 2 字节 (小端 UINT16)。', 'Periodically updates first 2 bytes of Assembly 101 Input (LE UINT16).')" @save-governance="saveGovernance" />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'devicenet-server.json' }}</span>{{ tr('（复用 SLCAN 串口，无传输层协议）', ' (Uses SLCAN serial, no transport layer)') }}</span>
        <div class="toolbar-group"><el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      </div>
      <div class="section-card">
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <el-form size="small" :inline="true" label-width="145px" style="margin-top: 8px">
          <el-form-item :label="tr('CAN 总线速率', 'CAN Bitrate')">
            <el-select v-model="config.canBitrate" :disabled="running" style="width: 115px">
              <el-option v-for="b in bitrateOptions" :key="b" :value="b" :label="`${b/1000} kbps`" />
            </el-select>
          </el-form-item>
          <el-form-item label="MAC ID (0..63)"><el-input-number v-model="config.macId" :min="0" :max="63" /></el-form-item>
          <el-form-item label="Body Format">
            <el-select v-model="config.bodyFormat" style="width: 120px">
              <el-option :value="0" label="0: 8/8" />
              <el-option :value="1" label="1: 8/16" />
              <el-option :value="2" label="2: 16/16" />
              <el-option :value="3" label="3: 16/8" />
              <el-option :value="4" label="4: EPATH" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('DupMAC 间隔(ms)', 'DupMAC Delay (ms)')"><el-input-number v-model="config.dupCheckDelay" :min="0" :step="100" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
