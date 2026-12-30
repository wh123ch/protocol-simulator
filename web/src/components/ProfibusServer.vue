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
const tab = ref('slave')
const configPath = ref('')
const listenAddr = ref('')
const slave = reactive({ slaveAddr: 3, identNumber: '0x0515', masterAdd: 255, b0: '0x00', b1: '0x05', readyDX: false, inputHex: '12 34', outputHex: '00 00', inSize: 2, outSize: 2 })

const opOptions = computed(() => [
  { value: 'Data_Exchange', label: 'Data_Exchange' },
  { value: 'SLAVE_DIAG(60)', label: 'Slave_Diag (SAP 60)' },
  { value: 'SET_PRM(61)', label: 'Set_Prm (SAP 61)' },
  { value: 'MS0/CHK_CFG(62)', label: 'Chk_Cfg (SAP 62)' },
  { value: 'FDL_STAT', label: 'FDL_Stat (SD1)' },
])
const errorCodeOptions = computed(() => [
  { value: '0x04', label: 'Cfg_Fault (b0.2)' },
  { value: '0x40', label: 'Prm_Fault (b0.6)' },
])

function defaultGovernance() {
  return { maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: [], responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [] }
}

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
  fcsErrors: 0, broadcasts: 0, addrMismatch: 0,
})

const config = reactive({
  portName: '', baudRate: 9600, dataBits: 8, parity: 'E', stopBits: '1', timeoutMs: 1000, frameGapMs: 0,
  slaveAddr: 3, identNumber: 0x0515, cfgHex: '31', inputHex: '12 34', outputHex: '00 00', extDiagHex: '01 02', groupIdent: 0,
  governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('FCS 校验错', 'FCS Errors'), value: stats.fcsErrors ?? 0, tone: (stats.fcsErrors ?? 0) > 0 ? 'err' : '' },
  { label: tr('广播帧', 'Broadcasts'), value: stats.broadcasts ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatch ?? 0, tone: (stats.addrMismatch ?? 0) > 0 ? 'warn' : '' },
])

function buildConfigPayload() {
  return {
    ...config,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    slaveAddr: Number(config.slaveAddr) || 3,
    identNumber: Number(config.identNumber) || 0x0515,
    groupIdent: Number(config.groupIdent) || 0,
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
  if (s.slave) Object.assign(slave, s.slave)
  if (s.stats) Object.assign(stats, s.stats)
}

async function onUpdateInput() {
  try { await invoke('update_input', { inputHex: slave.inputHex }); await loadSnapshot(false); ElMessage.success(tr('从站输入映像已更新', 'Slave input image updated')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onDiagFlag(flag, on) {
  try { await invoke('set_diag_flag', { flag, on }); await loadSnapshot(false) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onSave() {
  try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 profibus-dp-server.json', 'Saved profibus-dp-server.json')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function onReset() {
  try { await invoke('reset_config'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Default config restored')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try { await invoke('save_governance', config.governance); await loadSnapshot(false); ElMessage.success(tr('治理与仿真规则已保存', 'Governance & simulation rules saved')) }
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
    <el-tab-pane :label="tr('DP 从站状态与映像', 'DP Slave Status & Image')" name="slave">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('从站地址 / Ident', 'Slave Addr / Ident') }}</div><div class="stat-val mono">{{ slave.slaveAddr }} / {{ slave.identNumber }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('锁定主站', 'Locked Master') }}</div><div class="stat-val mono">{{ slave.masterAdd === 255 ? tr('未锁定', 'Unlocked') : slave.masterAdd }}</div></div>
        <div class="stat-card"><div class="stat-label">Status b0 / b1</div><div class="stat-val mono">{{ slave.b0 }} / {{ slave.b1 }}</div></div>
        <div class="stat-card"><div class="stat-label">Data_Exchange</div><div class="stat-val" :class="slave.readyDX ? 'ok' : ''">{{ slave.readyDX ? tr('就绪', 'Ready') : tr('待参数化', 'Await Prm') }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">{{ tr('串口', 'Serial') }}: {{ listenAddr || config.portName || tr('未打开', 'Closed') }}</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('过程映像（从站视角：Input=从站→主站，Output=主站→从站）', 'Process Image (Slave View: Input=Slave→Master, Output=Master→Slave)') }}</div>
        <div class="toolbar-group">
          <span class="muted">Input (Hex, {{ slave.inSize }}B)</span>
          <el-input v-model="slave.inputHex" size="small" style="width: 210px" class="mono" />
          <el-button size="small" type="primary" @click="onUpdateInput">{{ tr('写入 Input', 'Write Input') }}</el-button>
          <span class="muted" style="margin-left: 12px">Output (Hex, {{ slave.outSize }}B):</span>
          <span class="mono">{{ slave.outputHex || '-' }}</span>
        </div>
      </div>
      <div class="section-card" style="margin-top: 8px">
        <div class="section-title">{{ tr('诊断标志注入（触发 Data_Exchange 应答 FC_DH 提示主站重新诊断）', 'Diag Flag Injection (triggers FC_DH on Data_Exchange to request re-diag)') }}</div>
        <div class="toolbar-group">
          <el-button size="small" type="warning" @click="onDiagFlag('ext', true)">{{ tr('置位 Ext_Diag', 'Set Ext_Diag') }}</el-button>
          <el-button size="small" @click="onDiagFlag('ext', false)">{{ tr('清除 Ext_Diag', 'Clear Ext_Diag') }}</el-button>
          <el-button size="small" type="warning" @click="onDiagFlag('cfg_fault', true)">{{ tr('置位 Cfg_Fault', 'Set Cfg_Fault') }}</el-button>
          <el-button size="small" type="warning" @click="onDiagFlag('prm_fault', true)">{{ tr('置位 Prm_Fault', 'Set Prm_Fault') }}</el-button>
          <el-button size="small" type="danger" @click="onDiagFlag('reset_prm', true)">{{ tr('复位参数锁定 (Prm_Req=1)', 'Reset Prm Lock (Prm_Req=1)') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="stats">
      <ServerConnStatsPane mode="serial" :show-access-control="false" :can-disconnect="false" :running="running" :listen-addr="listenAddr" :stats="stats" :extra-stats="extraStats" @reset-stats="resetStats" />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane mode="serial" :governance="config.governance" :op-options="opOptions" :error-code-options="errorCodeOptions" :target-placeholder="tr('可留空=全部', 'Optional = all')" :sim-note="tr('按周期自动更新从站 Input 映像前 2 字节 (大端 UINT16)。', 'Periodically updates the first 2 bytes of slave Input image (big-endian UINT16).')" @save-governance="saveGovernance" />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'profibus-dp-server.json' }}</span>{{ tr('（纯串口 8E1，无传输层协议）', ' (Serial 8E1 only, no transport layer)') }}</span>
        <div class="toolbar-group"><el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('RS-485 串口参数（规范要求 8E1）', 'RS-485 Serial Parameters (Spec requires 8E1)') }}</div>
        <SerialConfigBar v-model="config" :disabled="running" show-timeout />
        <el-alert v-if="Number(config.baudRate) > 19200" type="warning" :closable="false" style="margin-top: 8px" :title="tr('硬件边界提示：普通 USB-RS485 适配器仅稳定支持 9600/19200 bps（更高波特率如 1.5M~12M 及 33 Tbit t_SYN 需专用 CP 卡如 CP5612）。', 'Hardware note: Standard USB-RS485 adapters reliably support 9600/19200 bps only (1.5M–12M and 33 Tbit t_SYN require dedicated CP cards like CP5612).')" />
        <el-form size="small" :inline="true" label-width="145px" style="margin-top: 10px">
          <el-form-item :label="tr('从站地址 (0..125)', 'Slave Addr (0..125)')"><el-input-number v-model="config.slaveAddr" :min="0" :max="125" /></el-form-item>
          <el-form-item label="Ident_Number"><el-input-number v-model="config.identNumber" :min="0" :max="65535" /></el-form-item>
          <el-form-item :label="tr('默认 Chk_Cfg Hex', 'Default Chk_Cfg Hex')"><el-input v-model="config.cfgHex" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="Ext_Diag Hex"><el-input v-model="config.extDiagHex" style="width: 140px" class="mono" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
