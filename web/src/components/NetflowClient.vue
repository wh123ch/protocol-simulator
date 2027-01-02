<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, VideoPlay, VideoPause, Warning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('builder')

const config = reactive({
  host: '127.0.0.1',
  format: 'netflow9',
  transport: 'udp',
  port: 2055,
  sourceId: 1,
  obsDomainId: 1,
  agentAddr: '10.0.0.1',
  subAgentId: 0,
  sourceIfIndex: 1,
  samplingRate: 100,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  writeTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  format: 'netflow9',
  transport: 'udp',
  lastError: '',
  txCount: 0,
  txBytes: 0,
  errCount: 0,
  nf9Seq: 0,
  ipfixSeq: 0,
  sflowSeq: 0,
})

const periodic = reactive({
  running: false,
  sent: 0,
  errors: 0,
  lastSentAt: '',
  lastError: '',
})

const nf9Draft = reactive({
  templateId: 256,
  includeTemplate: true,
  includeData: true,
  includeOptions: false,
  ipv6: false,
  srcIp: '192.0.2.10',
  dstIp: '198.51.100.20',
  srcPort: 52400,
  dstPort: 443,
  protocol: 6,
  tcpFlags: 0x18,
  direction: 0,
  inputIf: 1,
  outputIf: 2,
  bytes: 64200,
  packets: 48,
  seqJump: 0,
})

const ipfixDraft = reactive({
  templateId: 256,
  includeTemplate: true,
  includeData: true,
  includeOptions: false,
  enterpriseIe: true,
  enterprisePen: 32473,
  ipv6: false,
  srcIp: '192.0.2.10',
  dstIp: '198.51.100.20',
  srcPort: 52400,
  dstPort: 443,
  protocol: 6,
  tcpFlags: 0x18,
  direction: 0,
  inputIf: 1,
  outputIf: 2,
  bytes: 64200,
  packets: 48,
  appName: 'protosim-api',
  appLatencyMs: 18,
  seqJump: 0,
})

const sflowDraft = reactive({
  expanded: false,
  includeFlow: true,
  includeCounter: true,
  includeProc: true,
  samplingRate: 100,
  srcMac: '02:00:5E:00:01:10',
  dstMac: '02:00:5E:00:02:20',
  vlan: 100,
  srcIp: '192.0.2.10',
  dstIp: '198.51.100.20',
  protocol: 6,
  srcPort: 51234,
  dstPort: 443,
  tcpFlags: 0x18,
  frameLength: 1420,
  ifIndex: 1,
  ifSpeedMbps: 1000,
  inOctets: 98765432,
  outOctets: 12345678,
  inUcastPkts: 5200,
  outUcastPkts: 4800,
  inErrors: 0,
  outErrors: 0,
  seqJump: 0,
})

const periodicForm = reactive({
  intervalMs: 1000,
  maxCount: 0,
  templateRefreshEvery: 5,
  randomize: true,
  enterpriseIe: true,
  includeCounter: true,
})

const rawHex = ref('')
const lastSummary = ref('')

const formatOptions = computed(() => [
  { value: 'netflow9', label: 'NetFlow v9 (RFC 3954)' },
  { value: 'ipfix', label: 'IPFIX (RFC 7011)' },
  { value: 'sflow5', label: 'sFlow v5 (XDR)' },
])

const transportOptions = computed(() => [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP (IPFIX)' },
])

const protoOptions = computed(() => [
  { value: 6, label: '6 (TCP)' },
  { value: 17, label: '17 (UDP)' },
  { value: 1, label: '1 (ICMP)' },
])

const presetButtons = computed(() => [
  { id: 'nf9_v4_flow', label: tr('NFv9 IPv4 模板+流', 'NFv9 IPv4 Tmpl+Flow') },
  { id: 'nf9_v6_flow', label: tr('NFv9 IPv6 模板+流', 'NFv9 IPv6 Tmpl+Flow') },
  { id: 'nf9_options', label: tr('NFv9 Options 采样参数', 'NFv9 Options Data') },
  { id: 'nf9_missing_tmpl', label: tr('NFv9 无模板数据 (告警)', 'NFv9 Missing Tmpl') },
  { id: 'nf9_seq_gap', label: tr('NFv9 序号跳号 (+5)', 'NFv9 Seq Gap (+5)') },
  { id: 'ipfix_std_flow', label: tr('IPFIX 标准流', 'IPFIX Std Flow') },
  { id: 'ipfix_enterprise_ie', label: tr('IPFIX 企业 IE (PEN=32473)', 'IPFIX Enterprise IE') },
  { id: 'ipfix_options', label: tr('IPFIX Options 记录', 'IPFIX Options Data') },
  { id: 'ipfix_missing_tmpl', label: tr('IPFIX 无模板数据', 'IPFIX Missing Tmpl') },
  { id: 'ipfix_withdraw', label: tr('IPFIX 撤回模板 256', 'IPFIX Withdraw 256') },
  { id: 'ipfix_seq_gap', label: tr('IPFIX 序号跳号 (+5)', 'IPFIX Seq Gap (+5)') },
  { id: 'sflow_http_tcp', label: tr('sFlow TCP/HTTPS 包头', 'sFlow TCP/HTTPS Hdr') },
  { id: 'sflow_dns_udp', label: tr('sFlow UDP/DNS 包头', 'sFlow UDP/DNS Hdr') },
  { id: 'sflow_if_counters', label: tr('sFlow 接口+CPU 计数器', 'sFlow If+CPU Counter') },
  { id: 'sflow_combined', label: tr('sFlow 组合样本', 'sFlow Combined') },
  { id: 'sflow_seq_gap', label: tr('sFlow 序号跳号 (+5)', 'sFlow Seq Gap (+5)') },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected':
      return config.transport === 'tcp' && config.format === 'ipfix'
        ? tr('IPFIX TCP 已连接', 'IPFIX TCP Connected')
        : tr('UDP 导出器就绪', 'UDP Exporter Ready')
    case 'reconnecting':
      return tr('重连中', 'Reconnecting')
    case 'disconnected':
      return tr('已断开', 'Disconnected')
    default:
      return tr('未连接', 'Not Connected')
  }
})

watch(() => config.format, (fmt) => {
  if (fmt !== 'ipfix') config.transport = 'udp'
  if (fmt === 'netflow9' && (config.port === 4739 || config.port === 6343)) config.port = 2055
  if (fmt === 'ipfix' && (config.port === 2055 || config.port === 6343)) config.port = 4739
  if (fmt === 'sflow5' && (config.port === 2055 || config.port === 4739)) config.port = 6343
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 2055,
    sourceId: Number(config.sourceId) || 1,
    obsDomainId: Number(config.obsDomainId) || 1,
    subAgentId: Number(config.subAgentId) || 0,
    sourceIfIndex: Number(config.sourceIfIndex) || 1,
    samplingRate: Number(config.samplingRate) || 100,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.periodic) Object.assign(periodic, s.periodic)
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendNF9(override = {}) {
  try {
    const flow = {
      srcIp: nf9Draft.srcIp,
      dstIp: nf9Draft.dstIp,
      srcPort: Number(nf9Draft.srcPort) || 0,
      dstPort: Number(nf9Draft.dstPort) || 0,
      protocol: Number(nf9Draft.protocol) || 6,
      tcpFlags: Number(nf9Draft.tcpFlags) || 0,
      direction: Number(nf9Draft.direction) || 0,
      inputIf: Number(nf9Draft.inputIf) || 1,
      outputIf: Number(nf9Draft.outputIf) || 2,
      bytes: Number(nf9Draft.bytes) || 0,
      packets: Number(nf9Draft.packets) || 1,
      ipv6: Boolean(nf9Draft.ipv6),
    }
    const r = await invoke('send_netflow9', {
      sourceId: Number(config.sourceId) || 1,
      templateId: Number(nf9Draft.templateId) || 256,
      includeTemplate: Boolean(nf9Draft.includeTemplate),
      includeData: Boolean(nf9Draft.includeData),
      includeOptions: Boolean(nf9Draft.includeOptions),
      ipv6: Boolean(nf9Draft.ipv6),
      seqJump: Number(nf9Draft.seqJump) || 0,
      flows: [flow],
      ...override,
    })
    applySnap(r, false)
    if (r?.summary) { lastSummary.value = r.summary; ElMessage.success(r.summary) }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendIPFIX(override = {}) {
  try {
    const flow = {
      srcIp: ipfixDraft.srcIp,
      dstIp: ipfixDraft.dstIp,
      srcPort: Number(ipfixDraft.srcPort) || 0,
      dstPort: Number(ipfixDraft.dstPort) || 0,
      protocol: Number(ipfixDraft.protocol) || 6,
      tcpFlags: Number(ipfixDraft.tcpFlags) || 0,
      direction: Number(ipfixDraft.direction) || 0,
      inputIf: Number(ipfixDraft.inputIf) || 1,
      outputIf: Number(ipfixDraft.outputIf) || 2,
      bytes: Number(ipfixDraft.bytes) || 0,
      packets: Number(ipfixDraft.packets) || 1,
      appName: ipfixDraft.appName,
      appLatencyMs: Number(ipfixDraft.appLatencyMs) || 0,
      ipv6: Boolean(ipfixDraft.ipv6),
    }
    const r = await invoke('send_ipfix', {
      obsDomainId: Number(config.obsDomainId) || 1,
      templateId: Number(ipfixDraft.templateId) || 256,
      includeTemplate: Boolean(ipfixDraft.includeTemplate),
      includeData: Boolean(ipfixDraft.includeData),
      includeOptions: Boolean(ipfixDraft.includeOptions),
      enterpriseIe: Boolean(ipfixDraft.enterpriseIe),
      enterprisePen: Number(ipfixDraft.enterprisePen) || 32473,
      ipv6: Boolean(ipfixDraft.ipv6),
      seqJump: Number(ipfixDraft.seqJump) || 0,
      flows: [flow],
      ...override,
    })
    applySnap(r, false)
    if (r?.summary) { lastSummary.value = r.summary; ElMessage.success(r.summary) }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendSFlow() {
  try {
    const r = await invoke('send_sflow5', {
      agentAddr: config.agentAddr,
      subAgentId: Number(config.subAgentId) || 0,
      sourceId: Number(sflowDraft.ifIndex) || 1,
      expanded: Boolean(sflowDraft.expanded),
      includeFlow: Boolean(sflowDraft.includeFlow),
      includeCounter: Boolean(sflowDraft.includeCounter),
      includeProc: Boolean(sflowDraft.includeProc),
      samplingRate: Number(sflowDraft.samplingRate) || 100,
      srcMac: sflowDraft.srcMac,
      dstMac: sflowDraft.dstMac,
      vlan: Number(sflowDraft.vlan) || 0,
      srcIp: sflowDraft.srcIp,
      dstIp: sflowDraft.dstIp,
      protocol: Number(sflowDraft.protocol) || 6,
      srcPort: Number(sflowDraft.srcPort) || 0,
      dstPort: Number(sflowDraft.dstPort) || 0,
      tcpFlags: Number(sflowDraft.tcpFlags) || 0,
      frameLength: Number(sflowDraft.frameLength) || 1420,
      ifIndex: Number(sflowDraft.ifIndex) || 1,
      ifSpeedMbps: Number(sflowDraft.ifSpeedMbps) || 1000,
      inOctets: Number(sflowDraft.inOctets) || 0,
      outOctets: Number(sflowDraft.outOctets) || 0,
      inUcastPkts: Number(sflowDraft.inUcastPkts) || 0,
      outUcastPkts: Number(sflowDraft.outUcastPkts) || 0,
      inErrors: Number(sflowDraft.inErrors) || 0,
      outErrors: Number(sflowDraft.outErrors) || 0,
      seqJump: Number(sflowDraft.seqJump) || 0,
    })
    applySnap(r, false)
    if (r?.summary) { lastSummary.value = r.summary; ElMessage.success(r.summary) }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendPreset(id) {
  try {
    const r = await invoke('send_preset', { preset: id })
    applySnap(r, false)
    if (r?.summary) { lastSummary.value = r.summary; ElMessage.success(r.summary) }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    const r = await invoke('send_raw_hex', { hex: rawHex.value })
    applySnap(r, false)
    if (r?.summary) { lastSummary.value = r.summary; ElMessage.success(r.summary) }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function startPeriodic() {
  try {
    applySnap(await invoke('start_periodic', {
      format: config.format,
      intervalMs: Number(periodicForm.intervalMs) || 1000,
      maxCount: Number(periodicForm.maxCount) || 0,
      templateRefreshEvery: Number(periodicForm.templateRefreshEvery) || 5,
      randomize: Boolean(periodicForm.randomize),
      enterpriseIe: Boolean(periodicForm.enterpriseIe),
      includeCounter: Boolean(periodicForm.includeCounter),
    }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function stopPeriodic() {
  try { applySnap(await invoke('stop_periodic'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

let pollTimer = null
const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('netflow:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(async () => {
    try { applySnap(await invoke('get_snapshot'), false) } catch {}
  }, 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" type="info">{{ tr('单向导出器', 'Simplex Exporter') }}</el-tag>
          <span class="muted mono" style="font-size: 12px">
            TX={{ status.txCount }} ({{ status.txBytes }}B) ERR={{ status.errCount }} ·
            Seq(NF9={{ status.nf9Seq }} / IPFIX={{ status.ipfixSeq }} / sFlow={{ status.sflowSeq }})
          </span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running || !(config.format === 'ipfix' && config.transport === 'tcp')" @click="onReconnect">
          {{ tr('重连', 'Reconnect') }}
        </el-button>
      </div>

      <el-form inline label-width="108px" style="margin-top: 8px">
        <el-form-item :label="tr('采集器地址', 'Collector Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" />
        </el-form-item>
        <el-form-item :label="tr('遥测格式', 'Format')">
          <el-select v-model="config.format" :disabled="running" style="width: 190px">
            <el-option v-for="o in formatOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('传输层协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running || config.format !== 'ipfix'" style="width: 125px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('目标端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 96px" />
        </el-form-item>
        <el-form-item v-if="config.format === 'netflow9'" label="Source ID">
          <el-input-number v-model="config.sourceId" :min="1" :controls="false" style="width: 80px" />
        </el-form-item>
        <el-form-item v-if="config.format === 'ipfix'" label="ObsDomainID">
          <el-input-number v-model="config.obsDomainId" :min="1" :controls="false" style="width: 80px" />
        </el-form-item>
        <el-form-item v-if="config.format === 'sflow5'" :label="tr('代理 IP', 'Agent IP')">
          <el-input v-model="config.agentAddr" class="mono" style="width: 120px" />
        </el-form-item>
        <el-form-item v-if="config.format === 'ipfix' && config.transport === 'tcp'" :label="tr('自动重连', 'Auto Reconn')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item v-if="config.format === 'ipfix' && config.transport === 'tcp'" :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 96px" />
        </el-form-item>
      </el-form>
      <div v-if="lastSummary" class="mono muted" style="font-size: 11px">{{ tr('最近发送：', 'Last TX: ') }}{{ lastSummary }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('报文构造与发送', 'Flow / Counter Builder')" name="builder">
        <div style="height: 100%; overflow: auto; padding-right: 4px">
          <!-- NetFlow v9 Builder -->
          <div v-if="config.format === 'netflow9'" class="section-card">
            <div class="section-title">
              <span>NetFlow v9 (RFC 3954)</span>
              <div class="toolbar-group">
                <el-button size="small" type="warning" :disabled="!running" @click="sendNF9({ includeTemplate: false, includeData: true })">
                  {{ tr('仅发数据 (无模板)', 'Send Data (No Tmpl)') }}
                </el-button>
                <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendNF9()">
                  {{ tr('发送 NetFlow v9', 'Send NetFlow v9') }}
                </el-button>
              </div>
            </div>
            <el-form inline label-width="116px">
              <el-form-item label="Template ID"><el-input-number v-model="nf9Draft.templateId" :min="256" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('包含模板', 'Include Tmpl')"><el-switch v-model="nf9Draft.includeTemplate" /></el-form-item>
              <el-form-item :label="tr('包含数据', 'Include Data')"><el-switch v-model="nf9Draft.includeData" /></el-form-item>
              <el-form-item :label="tr('包含 Options', 'Include Opts')"><el-switch v-model="nf9Draft.includeOptions" /></el-form-item>
              <el-form-item label="IPv6"><el-switch v-model="nf9Draft.ipv6" /></el-form-item>
              <el-form-item :label="tr('源 IP', 'Src IP')"><el-input v-model="nf9Draft.srcIp" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('目的 IP', 'Dst IP')"><el-input v-model="nf9Draft.dstIp" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('协议', 'Protocol')"><el-select v-model="nf9Draft.protocol" style="width: 115px"><el-option v-for="o in protoOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('源端口', 'Src Port')"><el-input-number v-model="nf9Draft.srcPort" :min="0" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('目的端口', 'Dst Port')"><el-input-number v-model="nf9Draft.dstPort" :min="0" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('字节数', 'Bytes')"><el-input-number v-model="nf9Draft.bytes" :min="0" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('包数', 'Packets')"><el-input-number v-model="nf9Draft.packets" :min="1" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('序号跳号', 'Seq Jump')"><el-input-number v-model="nf9Draft.seqJump" :min="0" :max="1000" style="width: 96px" /></el-form-item>
            </el-form>
          </div>

          <!-- IPFIX Builder -->
          <div v-else-if="config.format === 'ipfix'" class="section-card">
            <div class="section-title">
              <span>IPFIX (RFC 7011)</span>
              <div class="toolbar-group">
                <el-button size="small" type="warning" :disabled="!running" @click="sendIPFIX({ includeTemplate: false, includeData: true })">
                  {{ tr('仅发数据 (无模板)', 'Send Data (No Tmpl)') }}
                </el-button>
                <el-button size="small" type="danger" :disabled="!running" @click="sendIPFIX({ withdrawOnly: true })">
                  {{ tr('撤回模板', 'Withdraw Tmpl') }}
                </el-button>
                <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendIPFIX()">
                  {{ tr('发送 IPFIX', 'Send IPFIX') }}
                </el-button>
              </div>
            </div>
            <el-form inline label-width="124px">
              <el-form-item label="Template ID"><el-input-number v-model="ipfixDraft.templateId" :min="256" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('包含模板', 'Include Tmpl')"><el-switch v-model="ipfixDraft.includeTemplate" /></el-form-item>
              <el-form-item :label="tr('包含数据', 'Include Data')"><el-switch v-model="ipfixDraft.includeData" /></el-form-item>
              <el-form-item :label="tr('包含 Options', 'Include Opts')"><el-switch v-model="ipfixDraft.includeOptions" /></el-form-item>
              <el-form-item :label="tr('企业 IE (0x8000)', 'Enterprise IE')"><el-switch v-model="ipfixDraft.enterpriseIe" /></el-form-item>
              <el-form-item label="PEN"><el-input-number v-model="ipfixDraft.enterprisePen" :min="1" :controls="false" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('源 IP', 'Src IP')"><el-input v-model="ipfixDraft.srcIp" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('目的 IP', 'Dst IP')"><el-input v-model="ipfixDraft.dstIp" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('协议', 'Protocol')"><el-select v-model="ipfixDraft.protocol" style="width: 115px"><el-option v-for="o in protoOptions" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('源端口', 'Src Port')"><el-input-number v-model="ipfixDraft.srcPort" :min="0" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('目的端口', 'Dst Port')"><el-input-number v-model="ipfixDraft.dstPort" :min="0" :max="65535" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('字节数', 'Bytes')"><el-input-number v-model="ipfixDraft.bytes" :min="0" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('包数', 'Packets')"><el-input-number v-model="ipfixDraft.packets" :min="1" style="width: 100px" /></el-form-item>
              <el-form-item v-if="ipfixDraft.enterpriseIe" :label="tr('应用名 (变长)', 'appName (var)')"><el-input v-model="ipfixDraft.appName" class="mono" style="width: 145px" /></el-form-item>
              <el-form-item v-if="ipfixDraft.enterpriseIe" :label="tr('时延 (ms)', 'appLatencyMs')"><el-input-number v-model="ipfixDraft.appLatencyMs" :min="0" style="width: 96px" /></el-form-item>
              <el-form-item :label="tr('序号跳号', 'Seq Jump')"><el-input-number v-model="ipfixDraft.seqJump" :min="0" :max="1000" style="width: 96px" /></el-form-item>
            </el-form>
          </div>

          <!-- sFlow v5 Builder -->
          <div v-else class="section-card">
            <div class="section-title">
              <span>sFlow v5 (XDR)</span>
              <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendSFlow">
                {{ tr('发送 sFlow v5', 'Send sFlow v5') }}
              </el-button>
            </div>
            <el-form inline label-width="118px">
              <el-form-item :label="tr('Flow Sample', 'Flow Sample')"><el-switch v-model="sflowDraft.includeFlow" /></el-form-item>
              <el-form-item :label="tr('Counter Sample', 'Counter Sample')"><el-switch v-model="sflowDraft.includeCounter" /></el-form-item>
              <el-form-item :label="tr('CPU/内存', 'Proc Counter')"><el-switch v-model="sflowDraft.includeProc" /></el-form-item>
              <el-form-item :label="tr('扩展格式 (3/4)', 'Expanded (3/4)')"><el-switch v-model="sflowDraft.expanded" /></el-form-item>
              <el-form-item :label="tr('采样率 (1:N)', 'Sampling (1:N)')"><el-input-number v-model="sflowDraft.samplingRate" :min="1" style="width: 100px" /></el-form-item>
              <el-form-item label="VLAN"><el-input-number v-model="sflowDraft.vlan" :min="0" :max="4094" style="width: 96px" /></el-form-item>
              <el-form-item :label="tr('源 MAC', 'Src MAC')"><el-input v-model="sflowDraft.srcMac" class="mono" style="width: 155px" /></el-form-item>
              <el-form-item :label="tr('目的 MAC', 'Dst MAC')"><el-input v-model="sflowDraft.dstMac" class="mono" style="width: 155px" /></el-form-item>
              <el-form-item :label="tr('源 IP', 'Src IP')"><el-input v-model="sflowDraft.srcIp" class="mono" style="width: 145px" /></el-form-item>
              <el-form-item :label="tr('目的 IP', 'Dst IP')"><el-input v-model="sflowDraft.dstIp" class="mono" style="width: 145px" /></el-form-item>
              <el-form-item :label="tr('协议', 'Protocol')"><el-select v-model="sflowDraft.protocol" style="width: 112px"><el-option v-for="o in protoOptions.slice(0,2)" :key="o.value" :value="o.value" :label="o.label" /></el-select></el-form-item>
              <el-form-item :label="tr('源端口', 'Src Port')"><el-input-number v-model="sflowDraft.srcPort" :min="1" :max="65535" style="width: 98px" /></el-form-item>
              <el-form-item :label="tr('目的端口', 'Dst Port')"><el-input-number v-model="sflowDraft.dstPort" :min="1" :max="65535" style="width: 98px" /></el-form-item>
              <el-form-item label="ifIndex"><el-input-number v-model="sflowDraft.ifIndex" :min="1" style="width: 92px" /></el-form-item>
              <el-form-item :label="tr('速率(Mbps)', 'Speed(Mbps)')"><el-input-number v-model="sflowDraft.ifSpeedMbps" :min="10" style="width: 108px" /></el-form-item>
              <el-form-item :label="tr('入字节数', 'In Octets')"><el-input-number v-model="sflowDraft.inOctets" :min="0" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('出字节数', 'Out Octets')"><el-input-number v-model="sflowDraft.outOctets" :min="0" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('序号跳号', 'Seq Jump')"><el-input-number v-model="sflowDraft.seqJump" :min="0" :max="1000" style="width: 92px" /></el-form-item>
            </el-form>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('周期发送与场景', 'Periodic & Presets')" name="periodic">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('周期遥测导出', 'Periodic Telemetry Export') }}</span>
              <span class="muted mono" style="font-weight: 400">
                {{ periodic.running ? tr('运行中', 'Running') : tr('已停止', 'Stopped') }} · sent={{ periodic.sent }} err={{ periodic.errors }}
                <span v-if="periodic.lastSentAt"> · {{ periodic.lastSentAt }}</span>
              </span>
            </div>
            <el-form inline label-width="130px">
              <el-form-item :label="tr('发送间隔(ms)', 'Interval (ms)')"><el-input-number v-model="periodicForm.intervalMs" :min="100" :max="60000" :step="100" style="width: 115px" /></el-form-item>
              <el-form-item :label="tr('次数(0=持续)', 'Max (0=inf)')"><el-input-number v-model="periodicForm.maxCount" :min="0" :max="100000" style="width: 115px" /></el-form-item>
              <el-form-item :label="tr('模板刷新周期(包)', 'Tmpl Refresh (pkts)')"><el-input-number v-model="periodicForm.templateRefreshEvery" :min="1" :max="100" style="width: 98px" /></el-form-item>
              <el-form-item :label="tr('随机流参数', 'Randomize Flows')"><el-switch v-model="periodicForm.randomize" /></el-form-item>
              <el-form-item v-if="config.format === 'ipfix'" :label="tr('包含企业 IE', 'Enterprise IE')"><el-switch v-model="periodicForm.enterpriseIe" /></el-form-item>
              <el-form-item v-if="config.format === 'sflow5'" :label="tr('附带计数器', 'With Counters')"><el-switch v-model="periodicForm.includeCounter" /></el-form-item>
              <el-form-item>
                <el-button v-if="!periodic.running" type="primary" :icon="VideoPlay" :disabled="!running" @click="startPeriodic">{{ tr('启动', 'Start') }}</el-button>
                <el-button v-else type="danger" :icon="VideoPause" @click="stopPeriodic">{{ tr('停止', 'Stop') }}</el-button>
              </el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('一键测试场景（使用当前目标端口）', 'One-Click Test Scenarios (uses current target port)') }}</span>
              <span class="muted" style="font-weight: 400">{{ tr('请确保所选场景与当前遥测格式/目标端口一致', 'Ensure scenario matches current format/target port') }}</span>
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px">
              <el-button v-for="p in presetButtons" :key="p.id" size="small" :icon="Warning" :disabled="!running" @click="sendPreset(p.id)">
                {{ p.label }}
              </el-button>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX', 'Raw HEX')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('发送自定义原始 HEX 报文', 'Send Custom Raw HEX Packet') }}</span></div>
          <el-input v-model="rawHex" type="textarea" :rows="5" class="mono" style="margin-bottom: 8px" :placeholder="tr('例如: 00 09 00 01 ...', 'e.g. 00 09 00 01 ...')" />
          <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
